package ergo.ecash

import scorex.crypto.authds.{ADKey, ADValue}
import scorex.crypto.authds.avltree.batch.{BatchAVLProver, Insert}
import scorex.crypto.hash.{Blake2b256, Digest32}
import sigma.Extensions.ArrayOps
import sigma.crypto.CryptoConstants
import sigma.crypto.Platform.Ecp
import sigma.data.{AvlTreeData, AvlTreeFlags, CGroupElement, ProveDHTuple}
import sigma.serialization.{GroupElementSerializer, SigmaSerializer}
import sigmastate.crypto.DiffieHellmanTupleProverInput

import java.math.BigInteger
import java.nio.{ByteBuffer, ByteOrder}
import scala.util.Try

/**
  * Native Ergo Linkable Ring Signature (LRS) cryptography on `secp256k1` — ZERO SNARKs!
  *
  * Construction:
  *   - Secondary generator `H = HashToCurve_NUMS(domainTag)` via deterministic try-and-increment
  *     compressed point decoding (`0x02 || Blake2b256(domainTag || counter)`), so `log_G(H)` is
  *     cryptographically unknown to everyone (including the pool deployer!).
  *   - Depositor `i` holds secret scalar `x_i`, deposits public key `P_i = x_i * G`.
  *   - Deterministic Key Image (nullifier tag): `I = x_i * H`.
  *   - On-chain Ring Proof: `atLeast(1, ringPks.map(pk => proveDHTuple(G, H, pk, I)))`.
  *     Ergo's native Sigma protocol proves `exists i : log_G(P_i) == log_H(I)` in zero knowledge
  *     without revealing `i`, while `AvlTree InsertOnly (0x01)` records `Blake2b256(I.getEncoded)`
  *     so each depositor can withdraw EXACTLY ONCE.
  */
object RingCrypto {

  val Generator: Ecp = CryptoConstants.dlogGroup.generator

  def be32(v: Int): Array[Byte]  = ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(v).array()
  def be64(v: Long): Array[Byte] = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(v).array()

  /**
    * Deterministic Nothing-Up-My-Sleeve (NUMS) Hash-to-Curve on `secp256k1`:
    * Finds the first `counter >= 0` where `0x02 || Blake2b256(domainTag || be32(counter))`
    * decodes to a valid non-identity point on `secp256k1`. Nobody knows `log_G(H)`!
    */
  def deriveNumsGenerator(domainTag: String): Ecp = {
    val identity = CryptoConstants.dlogGroup.identity
    var c        = 0
    while (c < 10000) {
      val xBytes = Blake2b256.hash(domainTag.getBytes("UTF-8") ++ be32(c))
      val comp   = Array(0x02.toByte) ++ xBytes
      val ptOpt  = Try(GroupElementSerializer.parse(SigmaSerializer.startReader(comp))).toOption
      ptOpt match {
        case Some(pt) if pt != identity && pt != Generator => return pt
        case _                                             => c += 1
      }
    }
    throw new IllegalStateException(s"Failed to derive NUMS generator for $domainTag")
  }

  def publicKey(secret: BigInteger): Ecp =
    CryptoConstants.dlogGroup.exponentiate(Generator, secret)

  def keyImage(secret: BigInteger, poolH: Ecp): Ecp =
    CryptoConstants.dlogGroup.exponentiate(poolH, secret)

  def encodedPoint(p: Ecp): Array[Byte] =
    CGroupElement(p).getEncoded.toArray

  def nullifierKey(keyImage: Ecp): Array[Byte] =
    Blake2b256.hash(encodedPoint(keyImage))

  def ringProverSecret(secret: BigInteger, poolH: Ecp): DiffieHellmanTupleProverInput = {
    val pk = publicKey(secret)
    val ki = keyImage(secret, poolH)
    DiffieHellmanTupleProverInput(secret, ProveDHTuple(Generator, poolH, pk, ki))
  }

  def toGroupElem(p: Ecp): CGroupElement = CGroupElement(p)

  /**
    * Insert-Only (`0x01`) AVL+ Nullifier Set (`keyLength = 32`, `valueLengthOpt = Some(1)`).
    * Once a key image hash is inserted, it can never be updated, removed, or inserted a second time.
    */
  class NullifierAvlProver {
    private val prover = new BatchAVLProver[Digest32, Blake2b256.type](keyLength = 32, valueLengthOpt = Some(1))

    def currentTreeData: AvlTreeData =
      AvlTreeData(
        digest = prover.digest.toColl,
        treeFlags = AvlTreeFlags.InsertOnly,
        keyLength = 32,
        valueLengthOpt = Some(1)
      )

    def spendKeyImage(ki: Ecp): Try[(AvlTreeData, Array[Byte])] = Try {
      val key = ADKey @@ nullifierKey(ki)
      prover.performOneOperation(Insert(key, ADValue @@ Array(1.toByte))).get
      val proof = prover.generateProof()
      (currentTreeData, proof)
    }
  }
}
