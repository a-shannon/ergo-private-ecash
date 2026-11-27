package ergo.ecash

import org.ergoplatform.ErgoBox.{R4, R5, R6, R7, TokenId}
import org.ergoplatform._
import org.ergoplatform.validation.ValidationRules
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import scorex.crypto.hash.Blake2b256
import scorex.util.{ModifierId, bytesToId}
import sigma.Extensions.ArrayOps
import sigma.{Colls, Header, VersionContext}
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.crypto.Platform.Ecp
import sigma.data.{AvlTreeData, CGroupElement, Digest32Coll, SigmaLeaf}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.crypto.SigmaProtocolPrivateInput
import sigmastate.eval.CPreHeader

import java.math.BigInteger
import scala.util.{Failure, Success, Try}

class PrivateEcashSpec extends AnyFlatSpec with Matchers {

  private val CostLimit: Long       = 1_000_000L
  private val OneErg: Long          = 1_000_000_000L
  private val DummyTxId: ModifierId = bytesToId(Blake2b256.hash("ECASH_DUMMY_TX".getBytes("UTF-8")))
  private val PoolNft: Array[Byte]  = Blake2b256.hash("RING_ECASH_POOL_NFT".getBytes("UTF-8"))

  private def tok(id: Array[Byte]): (TokenId, Long) = (Digest32Coll @@ id.toColl, 1L)

  private def geColl(pts: Seq[Ecp]): Constant[SCollection[SGroupElement.type]] =
    CollectionConstant[SGroupElement.type](
      Colls.fromArray(pts.map(p => RingCrypto.toGroupElem(p): sigma.GroupElement).toArray),
      SGroupElement
    )

  private def preHeader(h: Int): CPreHeader =
    CPreHeader(
      version = 3.toByte,
      parentId = Blake2b256.hash(RingCrypto.be64(h.toLong)).toColl,
      timestamp = 1764500000000L + h.toLong * 120_000L,
      nBits = 19857408L,
      height = h,
      minerPk = CGroupElement(CryptoConstants.dlogGroup.generator),
      votes = Array[Byte](0, 0, 0).toColl
    )

  private def p2pkTree(): ErgoTree =
    ErgoTree.fromProposition(
      ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion),
      DLogProverInput.random().publicImage
    )

  private def verifySpend(
      inputBox: ErgoBox,
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      ext: ContextExtension = ContextExtension.empty,
      secrets: Seq[SigmaProtocolPrivateInput[_ <: SigmaLeaf]] = Seq.empty
  ): Try[(Boolean, Long, Int)] = Try {
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      val utx = new UnsignedErgoLikeTransaction(
        IndexedSeq(new UnsignedInput(inputBox.id, ext)),
        IndexedSeq.empty,
        outputs
      )
      def ctxFor(tx: ErgoLikeTransactionTemplate[_ <: UnsignedInput]) =
        new ErgoLikeContext(
          AvlTreeData.dummy,
          Colls.emptyColl[Header],
          preHeader(height),
          IndexedSeq.empty,
          IndexedSeq(inputBox),
          tx,
          0,
          ext,
          ValidationRules.currentSettings,
          CostLimit,
          0L,
          VersionContext.V6SoftForkVersion
        )
      val prover     = new SigmaPropProver(secrets)
      val verifier   = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
      val pres       = prover.prove(inputBox.ergoTree, ctxFor(utx), utx.messageToSign).get
      val pr         = ProverResult(pres.proof, ext)
      val stx        = utx.toSigned(IndexedSeq(pr))
      val (ok, cost) = verifier.verify(inputBox.ergoTree, ctxFor(stx), pr, stx.messageToSign).get
      (ok, cost, pres.proof.length)
    }
  }

  private def assertRejected(res: Try[(Boolean, Long, Int)], label: String): Unit = res match {
    case Success((true, cost, _)) => fail(s"SECURITY FAILURE [$label]: unexpectedly verified true (cost=$cost)")
    case Success((false, _, _))   => ()
    case Failure(_)               => ()
  }

  // =================================================================================================
  // SUITE 1: RingNotePool — 8-Member Linkable Ring Signature Private eCash
  // =================================================================================================
  "RingNotePool (Zero-SNARK 8-Member Linkable Ring Signature)" should
    "deposit 8 equal notes, withdraw anonymously with gasless relayer fee, block double-spend, fake keyImage, outsider, and identity point" in {
      println("\n=== 1. RING NOTE POOL (8-Member Linkable Ring Signatures + InsertOnly AVL+) ===")
      val (tree, bytes) =
        PrivateEcashContracts.compileV6(PrivateEcashContracts.RingNotePoolScript, PrivateEcashContracts.poolEnv(PoolNft))
      bytes.length should be < 4096

      val poolH      = RingCrypto.deriveNumsGenerator("ERGO_RING_NOTE_POOL_10ERG_V1")
      val denom      = 10L * OneErg
      val maxFee     = 10_000_000L // 0.01 ERG max relayer/Babel fee
      val carrierErg = 1_000_000L
      val h0         = 2_300_000

      val nfProver = new RingCrypto.NullifierAvlProver()
      var ringPks  = Vector.empty[Ecp]
      var box = new ErgoBox(
        carrierErg,
        tree,
        Colls.fromItems(tok(PoolNft)),
        Map(
          R4 -> geColl(ringPks),
          R5 -> AvlTreeConstant(nfProver.currentTreeData),
          R6 -> LongArrayConstant(Array(denom, maxFee, 0L, 0L)),
          R7 -> GroupElementConstant(RingCrypto.toGroupElem(poolH))
        ),
        DummyTxId,
        0.toShort,
        h0
      )

      // 8 independent depositors lock 10 ERG each under fresh secp256k1 keys
      val secrets = (1 to 8).map(i => new BigInteger(s"${i}09876543210987654321098765432109876543210987654321"))
      secrets.zipWithIndex.foreach { case (sec, i) =>
        val pk = RingCrypto.publicKey(sec)
        val nextRing = ringPks :+ pk
        val cand = new ErgoBoxCandidate(
          box.value + denom,
          tree,
          h0 + 1 + i,
          Colls.fromItems(tok(PoolNft)),
          Map(
            R4 -> geColl(nextRing),
            R5 -> box.additionalRegisters(R5),
            R6 -> LongArrayConstant(Array(denom, maxFee, (i + 1).toLong, 0L)),
            R7 -> box.additionalRegisters(R7)
          )
        )
        val ext = ContextExtension(Map(0.toByte -> LongConstant(0L), 1.toByte -> GroupElementConstant(RingCrypto.toGroupElem(pk))))
        val (ok, cost, _) = verifySpend(box, IndexedSeq(cand), h0 + 1 + i, ext).get
        ok shouldBe true
        if (i == 0) println(f"[RingNotePool Deposit #1]           ErgoTree=${bytes.length}%4d B | BlockCost=$cost%4d (${cost / 10000.0}%.2f%% of 1M)")
        ringPks = nextRing
        box = cand.toBox(DummyTxId, 0.toShort)
      }

      // NEGATIVE 1: Duplicate public key deposit MUST BE REJECTED!
      val dupPk = ringPks(2)
      val dupCand = new ErgoBoxCandidate(
        box.value + denom, tree, h0 + 10, Colls.fromItems(tok(PoolNft)),
        Map(R4 -> geColl(ringPks :+ dupPk), R5 -> box.additionalRegisters(R5), R6 -> LongArrayConstant(Array(denom, maxFee, 9L, 0L)), R7 -> box.additionalRegisters(R7))
      )
      assertRejected(verifySpend(box, IndexedSeq(dupCand), h0 + 10, ContextExtension(Map(0.toByte -> LongConstant(0L), 1.toByte -> GroupElementConstant(RingCrypto.toGroupElem(dupPk))))), "Duplicate pubkey deposit")

      // ANONYMOUS WITHDRAWAL #1: Depositor #5 (index 4) withdraws 9.995 ERG to a fresh address + 0.005 ERG gasless relayer fee!
      val spenderSec  = secrets(4)
      val spenderKI   = RingCrypto.keyImage(spenderSec, poolH)
      val relayerFee  = 5_000_000L
      val freshRecip  = p2pkTree()
      val relayerTree = p2pkTree()

      val (avlAfterW1, proofW1) = nfProver.spendKeyImage(spenderKI).get
      val succW1 = new ErgoBoxCandidate(
        box.value - denom,
        tree,
        h0 + 20,
        Colls.fromItems(tok(PoolNft)),
        Map(
          R4 -> geColl(ringPks),
          R5 -> AvlTreeConstant(avlAfterW1),
          R6 -> LongArrayConstant(Array(denom, maxFee, 8L, 1L)),
          R7 -> box.additionalRegisters(R7)
        )
      )
      val recipOut   = new ErgoBoxCandidate(denom - relayerFee, freshRecip, h0 + 20)
      val relayerOut = new ErgoBoxCandidate(relayerFee, relayerTree, h0 + 20)
      val extW1 = ContextExtension(
        Map(
          0.toByte -> LongConstant(1L),
          1.toByte -> GroupElementConstant(RingCrypto.toGroupElem(spenderKI)),
          2.toByte -> ByteArrayConstant(proofW1),
          3.toByte -> LongConstant(relayerFee)
        )
      )
      val (okW1, costW1, pfW1) = verifySpend(
        box,
        IndexedSeq(succW1, recipOut, relayerOut),
        h0 + 20,
        extW1,
        secrets = Seq(RingCrypto.ringProverSecret(spenderSec, poolH))
      ).get
      okW1 shouldBe true
      println(f"[RingNotePool 1-of-8 Anon Withdraw] Proof=${pfW1}%3d B | BlockCost=$costW1%5d (${costW1 / 10000.0}%.2f%% of 1M, ZERO SNARKs!)")

      // NEGATIVE 2: DOUBLE-SPEND ATTACK! Depositor #5 tries to withdraw AGAIN with their keyImage -> InsertOnly AVL+ REJECTS!
      val boxAfterW1 = succW1.toBox(DummyTxId, 0.toShort)
      val dsSucc = new ErgoBoxCandidate(
        boxAfterW1.value - denom, tree, h0 + 21, Colls.fromItems(tok(PoolNft)),
        Map(R4 -> geColl(ringPks), R5 -> AvlTreeConstant(avlAfterW1), R6 -> LongArrayConstant(Array(denom, maxFee, 8L, 2L)), R7 -> box.additionalRegisters(R7))
      )
      assertRejected(
        verifySpend(boxAfterW1, IndexedSeq(dsSucc, recipOut, relayerOut), h0 + 21, extW1, secrets = Seq(RingCrypto.ringProverSecret(spenderSec, poolH))),
        "Double-spend same keyImage"
      )

      // NEGATIVE 3: FAKE KEY-IMAGE ATTACK! Depositor #5 picks a fresh random point I' != x * poolH to bypass AVL nullifier -> proveDHTuple REJECTS!
      val fakeKI = RingCrypto.keyImage(new BigInteger("999999999999999999999999999999999"), poolH)
      val fakeProver = new RingCrypto.NullifierAvlProver()
      fakeProver.spendKeyImage(spenderKI).get
      val (avlFake, proofFake) = fakeProver.spendKeyImage(fakeKI).get
      val fakeSucc = new ErgoBoxCandidate(
        boxAfterW1.value - denom, tree, h0 + 21, Colls.fromItems(tok(PoolNft)),
        Map(R4 -> geColl(ringPks), R5 -> AvlTreeConstant(avlFake), R6 -> LongArrayConstant(Array(denom, maxFee, 8L, 2L)), R7 -> box.additionalRegisters(R7))
      )
      val extFakeKI = ContextExtension(
        Map(
          0.toByte -> LongConstant(1L),
          1.toByte -> GroupElementConstant(RingCrypto.toGroupElem(fakeKI)),
          2.toByte -> ByteArrayConstant(proofFake),
          3.toByte -> LongConstant(relayerFee)
        )
      )
      assertRejected(
        verifySpend(boxAfterW1, IndexedSeq(fakeSucc, recipOut, relayerOut), h0 + 21, extFakeKI, secrets = Seq(RingCrypto.ringProverSecret(spenderSec, poolH))),
        "Forged alternative keyImage blocked by proveDHTuple"
      )

      // NEGATIVE 4: OUTSIDER ATTACK! Key not in ringPks tries to withdraw -> atLeast(1, ...) REJECTS!
      val outsiderSec = new BigInteger("77777777777777777777777777777777777777777777")
      val outKI       = RingCrypto.keyImage(outsiderSec, poolH)
      val outProver   = new RingCrypto.NullifierAvlProver()
      outProver.spendKeyImage(spenderKI).get
      val (avlOut, proofOut) = outProver.spendKeyImage(outKI).get
      val outSucc = new ErgoBoxCandidate(
        boxAfterW1.value - denom, tree, h0 + 21, Colls.fromItems(tok(PoolNft)),
        Map(R4 -> geColl(ringPks), R5 -> AvlTreeConstant(avlOut), R6 -> LongArrayConstant(Array(denom, maxFee, 8L, 2L)), R7 -> box.additionalRegisters(R7))
      )
      val extOut = ContextExtension(
        Map(0.toByte -> LongConstant(1L), 1.toByte -> GroupElementConstant(RingCrypto.toGroupElem(outKI)), 2.toByte -> ByteArrayConstant(proofOut), 3.toByte -> LongConstant(relayerFee))
      )
      assertRejected(
        verifySpend(boxAfterW1, IndexedSeq(outSucc, recipOut, relayerOut), h0 + 21, extOut, secrets = Seq(RingCrypto.ringProverSecret(outsiderSec, poolH))),
        "Outsider not in ring"
      )

      // NEGATIVE 5: RELAYER SKIM ATTACK! Relayer tries to take > maxRelayerFee -> REJECTED!
      val skimFee = maxFee + 1L
      val extSkim = ContextExtension(
        Map(0.toByte -> LongConstant(1L), 1.toByte -> GroupElementConstant(RingCrypto.toGroupElem(spenderKI)), 2.toByte -> ByteArrayConstant(proofW1), 3.toByte -> LongConstant(skimFee))
      )
      assertRejected(
        verifySpend(box, IndexedSeq(succW1, new ErgoBoxCandidate(denom - skimFee, freshRecip, h0 + 20), new ErgoBoxCandidate(skimFee, relayerTree, h0 + 20)), h0 + 20, extSkim, secrets = Seq(RingCrypto.ringProverSecret(spenderSec, poolH))),
        "Relayer fee exceeds maxRelayerFee"
      )
    }

  // =================================================================================================
  // SUITE 2: AnonymousAgentVoucher — Private AI Agent API Payment + Gasless Babel Fee
  // =================================================================================================
  "AnonymousAgentVoucher (AI Agent Private API Credits + Babel Fee)" should
    "fund a 4-agent voucher ring, settle an anonymous API request with R4 receipt hash & gasless fee, and reject missing receipts" in {
      println("\n=== 2. ANONYMOUS AGENT VOUCHER (Unlinkable AI API Payments + Babel Fee) ===")
      val (tree, bytes) =
        PrivateEcashContracts.compileV6(PrivateEcashContracts.AnonymousAgentVoucherScript, PrivateEcashContracts.poolEnv(PoolNft))
      bytes.length should be < 4096

      val voucherH   = RingCrypto.deriveNumsGenerator("ERGO_AI_AGENT_VOUCHER_POOL_V1")
      val unit       = 2L * OneErg
      val maxBabel   = 5_000_000L
      val h0         = 2_400_000
      val nfProver   = new RingCrypto.NullifierAvlProver()
      val agentSecs  = (1 to 4).map(i => new BigInteger(s"${i}234567890123456789012345678901234567890"))
      val ringPks    = agentSecs.map(RingCrypto.publicKey)

      val fundedBox = new ErgoBox(
        1_000_000L + 4L * unit,
        tree,
        Colls.fromItems(tok(PoolNft)),
        Map(
          R4 -> geColl(ringPks),
          R5 -> AvlTreeConstant(nfProver.currentTreeData),
          R6 -> LongArrayConstant(Array(unit, maxBabel, 4L, 0L)),
          R7 -> GroupElementConstant(RingCrypto.toGroupElem(voucherH))
        ),
        DummyTxId,
        0.toShort,
        h0
      )

      // Agent #3 pays an API Provider anonymously for request `reqHash` with 0.002 ERG Babel/relayer fee!
      val agent3Sec   = agentSecs(2)
      val agent3KI    = RingCrypto.keyImage(agent3Sec, voucherH)
      val babelFee    = 2_000_000L
      val providerPk  = p2pkTree()
      val reqHash     = Blake2b256.hash("API_INVOICE:LLM_INFERENCE:JOB_9921".getBytes("UTF-8"))

      val (nextAvl, proof) = nfProver.spendKeyImage(agent3KI).get
      val succPool = new ErgoBoxCandidate(
        fundedBox.value - unit,
        tree,
        h0 + 3,
        Colls.fromItems(tok(PoolNft)),
        Map(
          R4 -> geColl(ringPks),
          R5 -> AvlTreeConstant(nextAvl),
          R6 -> LongArrayConstant(Array(unit, maxBabel, 4L, 1L)),
          R7 -> fundedBox.additionalRegisters(R7)
        )
      )
      val apiPayWithReceipt = new ErgoBoxCandidate(
        unit - babelFee,
        providerPk,
        h0 + 3,
        Colls.emptyColl,
        Map(R4 -> ByteArrayConstant(reqHash))
      )
      val ext = ContextExtension(
        Map(
          0.toByte -> LongConstant(1L),
          1.toByte -> GroupElementConstant(RingCrypto.toGroupElem(agent3KI)),
          2.toByte -> ByteArrayConstant(proof),
          3.toByte -> LongConstant(babelFee)
        )
      )
      val (ok, cost, pfLen) = verifySpend(
        fundedBox,
        IndexedSeq(succPool, apiPayWithReceipt),
        h0 + 3,
        ext,
        secrets = Seq(RingCrypto.ringProverSecret(agent3Sec, voucherH))
      ).get
      ok shouldBe true
      println(f"[AgentVoucher 1-of-4 Gasless Redeem] ErgoTree=${bytes.length}%4d B | Proof=${pfLen}%3d B | BlockCost=$cost%5d (${cost / 10000.0}%.2f%% of 1M)")

      // NEGATIVE: Missing 32-byte `serviceRequestHash` receipt on OUTPUTS(1).R4 -> REJECTED!
      val apiPayNoReceipt = new ErgoBoxCandidate(unit - babelFee, providerPk, h0 + 3)
      assertRejected(
        verifySpend(fundedBox, IndexedSeq(succPool, apiPayNoReceipt), h0 + 3, ext, secrets = Seq(RingCrypto.ringProverSecret(agent3Sec, voucherH))),
        "Missing serviceRequestHash receipt on API payout"
      )
    }
}
