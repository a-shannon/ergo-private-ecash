package ergo.ecash

import org.ergoplatform.ErgoBox.{R4, R5, R6, R7, TokenId}
import org.ergoplatform._
import org.ergoplatform.validation.ValidationRules
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import scorex.crypto.hash.Blake2b256
import scorex.util.{ModifierId, bytesToId}
import scorex.util.encode.Base16
import sigma.Extensions.ArrayOps
import sigma.{Colls, Header, VersionContext}
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.crypto.Platform.Ecp
import sigma.data.{AvlTreeData, CGroupElement, Digest32Coll}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigma.serialization.ValueSerializer
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.eval.CPreHeader

import java.math.BigInteger
import java.nio.file.{Files, Paths}
import scala.sys.process._

/**
  * End-to-End Pure-JS <-> Scala (`sigma-state 6.0.3`) cryptographic parity test for:
  *   - `docs/ergo-ring-prover.js` (Pure-JS secp256k1 + NUMS H + GF(2^192) + FiatShamirTree CTHRESHOLD(1, 8 proveDHTuple))
  *   - `docs/ergo-avl-prover.js` (Pure-JS InsertOnly 0x01 BatchAVLProver)
  *
  * Executes Node.js to build and sign a COMPLETE 1-of-8 Gasless Anonymous Ring Signature Withdrawal (448 B)
  * 100% in pure JavaScript and verifies it directly inside Ergo's real Scala `SigmaPropVerifier (6.0.3)`!
  */
class JsRingProverParitySpec extends AnyFlatSpec with Matchers {

  private def decodeConstant(hex: String): EvaluatedValue[_ <: SType] =
    ValueSerializer.deserialize(Base16.decode(hex).get).asInstanceOf[EvaluatedValue[_ <: SType]]

  private def geColl(pts: Seq[Ecp]): Constant[SCollection[SGroupElement.type]] =
    CollectionConstant[SGroupElement.type](
      Colls.fromArray(pts.map(p => RingCrypto.toGroupElem(p): sigma.GroupElement).toArray),
      SGroupElement
    )

  "Pure-JS ergo-ring-prover.js (1-of-8 Gasless Linkable Ring Signature)" should
    "match NUMS H, RingNotePool ErgoTree, bytesToSign, and verify TRUE (448 B) on real Scala SigmaPropVerifier 6.0.3!" in {
      val nodeOk = scala.util.Try(Seq("node", "--version").!!).toOption
      assume(nodeOk.isDefined, "Node.js required for JS<->Scala Ring Prover parity test")

      val poolNft    = Blake2b256.hash("JS_RING_PARITY_NFT_V1".getBytes("UTF-8"))
      val poolNftHex = Base16.encode(poolNft)
      val (poolTree, poolBytes) =
        PrivateEcashContracts.compileV6(PrivateEcashContracts.RingNotePoolScript, PrivateEcashContracts.poolEnv(poolNft))
      val poolH    = RingCrypto.deriveNumsGenerator("ERGO_RING_NOTE_POOL_10ERG_V1")
      val poolHHex = Base16.encode(RingCrypto.encodedPoint(poolH))

      val denom      = 100_000_000L // 0.1 ERG
      val maxFee     = 5_000_000L   // 0.005 ERG
      val relayerFee = 2_000_000L   // 0.002 ERG
      val poolVal    = 801_000_000L // 8 notes + 0.001 carrier
      val h0         = 2_300_000

      val secrets = (1 to 8).map(i => new BigInteger(s"${i}12345678901234567890123456789012345678901234567890"))
      val ringPks = secrets.map(RingCrypto.publicKey)
      val ringHex = ringPks.map(p => Base16.encode(RingCrypto.encodedPoint(p)))
      val realIdx = 5 // Depositor #6 (0-indexed = 5)

      val nfProver = new RingCrypto.NullifierAvlProver()
      val dummyId: ModifierId = bytesToId(Blake2b256.hash("JS_RING_PARITY_TX".getBytes("UTF-8")))
      val tok: (TokenId, Long) = (Digest32Coll @@ poolNft.toColl, 1L)
      val poolBox = new ErgoBox(
        poolVal,
        poolTree,
        Colls.fromItems(tok),
        Map(
          R4 -> geColl(ringPks),
          R5 -> AvlTreeConstant(nfProver.currentTreeData),
          R6 -> LongArrayConstant(Array(denom, maxFee, 8L, 0L)),
          R7 -> GroupElementConstant(RingCrypto.toGroupElem(poolH))
        ),
        dummyId,
        0.toShort,
        h0
      )

      val recipientTree = ErgoTree.fromProposition(
        ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion),
        DLogProverInput.random().publicImage
      )
      val minerFeeTreeHex = "1005040004000e36100204a00b08cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ea02d192a39a8cc7a701730073011001020402d19683030193a38cc7b2a57300000193c2b2a57301007473027303830108cdeeac93b1a57304"
      val minerFeeTree = sigma.serialization.ErgoTreeSerializer.DefaultSerializer.deserializeErgoTree(Base16.decode(minerFeeTreeHex).get)

      val ringJsPath = Paths.get("docs/ergo-ring-prover.js").toAbsolutePath.toString.replace("\\", "/")
      val script =
        s"""
           |const ring = require('$ringJsPath');
           |const numsH = ring.toHex(ring.compressPoint(ring.deriveNumsGenerator('ERGO_RING_NOTE_POOL_10ERG_V1')));
           |const pTree = ring.poolErgoTreeHex('$poolNftHex');
           |const res = ring.buildAndSignGaslessRingWithdrawTx({
           |  poolBox: { boxId: '${Base16.encode(poolBox.id)}', value: '${poolVal}n'.replace('n',''), ergoTree: pTree },
           |  poolNftHex: '$poolNftHex',
           |  ringPksHex: ${ringHex.map(h => s"'$h'").mkString("[", ",", "]")},
           |  spentKeyImagesHex: [],
           |  poolHHex: numsH,
           |  denominationNano: ${denom}n,
           |  maxRelayerFeeNano: ${maxFee}n,
           |  totalDeposits: 8n,
           |  totalWithdrawals: 0n,
           |  secretBigInt: ${secrets(realIdx).toString}n,
           |  realIdx: $realIdx,
           |  recipientErgoTreeHex: '${Base16.encode(recipientTree.bytes)}',
           |  relayerFeeNano: ${relayerFee}n,
           |  creationHeight: ${h0 + 1}
           |});
           |console.log('NUMS_H=' + numsH);
           |console.log('PTREE=' + pTree);
           |console.log('PROOF_LEN=' + res.proofBytesLength);
           |console.log('PROOF_HEX=' + res.signedTx.inputs[0].spendingProof.proofBytes);
           |console.log('MSG_HEX=' + res.messageToSignHex);
           |console.log('EXT0=' + res.signedTx.inputs[0].spendingProof.extension['0']);
           |console.log('EXT1=' + res.signedTx.inputs[0].spendingProof.extension['1']);
           |console.log('EXT2=' + res.signedTx.inputs[0].spendingProof.extension['2']);
           |console.log('EXT3=' + res.signedTx.inputs[0].spendingProof.extension['3']);
           |console.log('NEXT_R5=' + res.signedTx.outputs[0].additionalRegisters.R5);
           |""".stripMargin

      val tmp = Files.createTempFile("ergo-ring-js-parity-", ".js")
      try {
        Files.write(tmp, script.getBytes("UTF-8"))
        val out = Seq("node", tmp.toAbsolutePath.toString).!!
        def field(k: String): String =
          out.linesIterator.find(_.startsWith(k + "=")).getOrElse(fail(s"Missing $k in:\n$out")).stripPrefix(k + "=").trim

        // 1) Exact NUMS H, ErgoTree, and 448 B proof size checks
        field("NUMS_H") shouldBe poolHHex
        field("PTREE") shouldBe Base16.encode(poolBytes)
        field("PROOF_LEN").toInt shouldBe 448

        // 2) Reconstruct exact Ergo transaction from JS outputs/extension & verify bytesToSign + SigmaPropVerifier 6.0.3!
        val jsExt = ContextExtension(Map(
          0.toByte -> decodeConstant(field("EXT0")),
          1.toByte -> decodeConstant(field("EXT1")),
          2.toByte -> decodeConstant(field("EXT2")),
          3.toByte -> decodeConstant(field("EXT3"))
        ))
        val succPool = new ErgoBoxCandidate(
          poolVal - denom,
          poolTree,
          h0 + 1,
          Colls.fromItems(tok),
          Map(
            R4 -> geColl(ringPks),
            R5 -> decodeConstant(field("NEXT_R5")),
            R6 -> LongArrayConstant(Array(denom, maxFee, 8L, 1L)),
            R7 -> GroupElementConstant(RingCrypto.toGroupElem(poolH))
          )
        )
        val payout = new ErgoBoxCandidate(denom - relayerFee, recipientTree, h0 + 1)
        val feeOut = new ErgoBoxCandidate(relayerFee, minerFeeTree, h0 + 1)
        val utx = new UnsignedErgoLikeTransaction(
          IndexedSeq(new UnsignedInput(poolBox.id, jsExt)),
          IndexedSeq.empty,
          IndexedSeq(succPool, payout, feeOut)
        )

        // Exact bytesToSign parity!
        field("MSG_HEX") shouldBe Base16.encode(utx.messageToSign)

        // Verify the PURE-JS 448-byte Sigma Ring Proof directly inside Ergo's real SigmaPropVerifier 6.0.3!
        val jsProofBytes = Base16.decode(field("PROOF_HEX")).get
        val pr           = ProverResult(jsProofBytes, jsExt)
        val stx          = utx.toSigned(IndexedSeq(pr))
        val preHdr = CPreHeader(3.toByte, Blake2b256.hash(RingCrypto.be64(h0 + 1L)).toColl, 1764500000000L, 19857408L, h0 + 1, CGroupElement(CryptoConstants.dlogGroup.generator), Array[Byte](0, 0, 0).toColl)

        VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
          val ctx = new ErgoLikeContext(
            AvlTreeData.dummy, Colls.emptyColl[Header], preHdr,
            IndexedSeq.empty, IndexedSeq(poolBox), stx, 0, jsExt,
            ValidationRules.currentSettings, 1_000_000L, 0L, VersionContext.V6SoftForkVersion
          )
          val verifier = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
          val (ok, cost) = verifier.verify(poolTree, ctx, pr, stx.messageToSign).get
          ok shouldBe true
          println(f"[PURE-JS 1-OF-8 RING PROVER <-> SCALA 6.0.3] VERIFIED TRUE! | proof=${jsProofBytes.length} B | cost=$cost (${cost / 10000.0}%.2f%%)")
        }
      } finally {
        Files.deleteIfExists(tmp)
      }
    }
}
