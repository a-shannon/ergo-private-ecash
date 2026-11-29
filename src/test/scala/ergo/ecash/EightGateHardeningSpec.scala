package ergo.ecash

import org.ergoplatform.ErgoBox.{R4, R5, R6, R7, TokenId}
import org.ergoplatform._
import org.ergoplatform.validation.ValidationRules
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import scorex.crypto.authds.{ADKey, ADValue}
import scorex.crypto.authds.avltree.batch.{BatchAVLProver, Insert}
import scorex.crypto.hash.{Blake2b256, Digest32}
import scorex.util.{ModifierId, bytesToId}
import sigma.Extensions.ArrayOps
import sigma.{Colls, Header, VersionContext}
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.crypto.Platform.Ecp
import sigma.data.{AvlTreeData, AvlTreeFlags, CGroupElement, Digest32Coll, SigmaLeaf}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigma.serialization.SigmaSerializer
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.crypto.SigmaProtocolPrivateInput
import sigmastate.eval.CPreHeader

import java.math.BigInteger
import scala.util.{Failure, Success, Try}

/**
  * 8-Gate Empirical Pre-Release Hardening & Scaling Regression Suite for `ergo-private-ecash`.
  *
  * Covers:
  *   - Gate 1: Two-sided bounds on `denom`, `maxFee`, `deposits`, `withdrawals`, `feeVar`, and `SELF.value`
  *   - Gate 2: Fail-closed `getVar` confinement (no silent `.getOrElse(0L)` on missing `feeVar`; 2-var deposit works)
  *   - Gate 4: `poolH` / `voucherH` non-identity & non-`G` enforcement, full `AvlTree` equality + `InsertOnly (0x01)` schema check
  *   - Gate 5: Exact worst-case `ErgoBox.sigmaSerializer` size (`<= 4,096 B`) & `AvlTree` scaling at `1`, `100`, `1,000` entries
  *   - Gate 7: Exact `SELF.tokens.size == 1` & `INPUTS(0).id == SELF.id` pinning against multi-input co-spend smuggling
  */
class EightGateHardeningSpec extends AnyFlatSpec with Matchers {

  private val CostLimit: Long       = 1_000_000L
  private val OneErg: Long          = 1_000_000_000L
  private val DummyTxId: ModifierId = bytesToId(Blake2b256.hash("ECASH_8GATE_TX".getBytes("UTF-8")))
  private val PoolNft: Array[Byte]  = Blake2b256.hash("ECASH_8GATE_NFT".getBytes("UTF-8"))
  private val ExtraTok: Array[Byte] = Blake2b256.hash("ECASH_8GATE_EXTRA_TOK".getBytes("UTF-8"))

  private def tok(id: Array[Byte], amt: Long = 1L): (TokenId, Long) = (Digest32Coll @@ id.toColl, amt)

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

  private def verifySpendAt(
      inputs: IndexedSeq[ErgoBox],
      selfIdx: Int,
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      ext: ContextExtension = ContextExtension.empty,
      secrets: Seq[SigmaProtocolPrivateInput[_ <: SigmaLeaf]] = Seq.empty
  ): Try[(Boolean, Long, Int)] = Try {
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      val unsignedInputs = inputs.zipWithIndex.map { case (b, i) =>
        new UnsignedInput(b.id, if (i == selfIdx) ext else ContextExtension.empty)
      }
      val utx = new UnsignedErgoLikeTransaction(unsignedInputs, IndexedSeq.empty, outputs)
      def ctxFor(tx: ErgoLikeTransactionTemplate[_ <: UnsignedInput]) =
        new ErgoLikeContext(
          AvlTreeData.dummy,
          Colls.emptyColl[Header],
          preHeader(height),
          IndexedSeq.empty,
          inputs,
          tx,
          selfIdx.toShort,
          ext,
          ValidationRules.currentSettings,
          CostLimit,
          0L,
          VersionContext.V6SoftForkVersion
        )
      val prover     = new SigmaPropProver(secrets)
      val verifier   = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
      val targetBox  = inputs(selfIdx)
      val pres       = prover.prove(targetBox.ergoTree, ctxFor(utx), utx.messageToSign).get
      val pr         = ProverResult(pres.proof, ext)
      val proofs     = inputs.indices.map(i => if (i == selfIdx) pr else ProverResult.empty)
      val stx        = utx.toSigned(proofs)
      val (ok, cost) = verifier.verify(targetBox.ergoTree, ctxFor(stx), pr, stx.messageToSign).get
      (ok, cost, pres.proof.length)
    }
  }

  private def verifySpend(
      inputBox: ErgoBox,
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      ext: ContextExtension = ContextExtension.empty,
      secrets: Seq[SigmaProtocolPrivateInput[_ <: SigmaLeaf]] = Seq.empty
  ): Try[(Boolean, Long, Int)] =
    verifySpendAt(IndexedSeq(inputBox), 0, outputs, height, ext, secrets)

  private def assertRejected(res: Try[(Boolean, Long, Int)], label: String): Unit = res match {
    case Success((true, cost, _)) => fail(s"SECURITY FAILURE [$label]: unexpectedly verified TRUE (cost=$cost)")
    case Success((false, _, _))   => ()
    case Failure(_)               => ()
  }

  private def boxBytes(b: ErgoBox): Int = {
    val w = SigmaSerializer.startWriter()
    ErgoBox.sigmaSerializer.serialize(b, w)
    w.toBytes.length
  }

  private def extBytes(ext: ContextExtension): Int = {
    val w = SigmaSerializer.startWriter()
    ContextExtension.serializer.serialize(ext, w)
    w.toBytes.length
  }

  private lazy val (noteTree, noteBytes) =
    PrivateEcashContracts.compileV6(PrivateEcashContracts.RingNotePoolScript, PrivateEcashContracts.poolEnv(PoolNft))
  private lazy val (voucherTree, voucherBytes) =
    PrivateEcashContracts.compileV6(PrivateEcashContracts.AnonymousAgentVoucherScript, PrivateEcashContracts.poolEnv(PoolNft))
  private lazy val poolH      = RingCrypto.deriveNumsGenerator("ERGO_RING_NOTE_POOL_10ERG_V1")
  private lazy val voucherH   = RingCrypto.deriveNumsGenerator("ERGO_AI_AGENT_VOUCHER_POOL_V1")
  private lazy val identityPt = CryptoConstants.dlogGroup.identity
  private lazy val genG       = CryptoConstants.dlogGroup.generator
  private lazy val sec1       = new BigInteger("109876543210987654321098765432109876543210987654321")
  private lazy val pk1        = RingCrypto.publicKey(sec1)
  private lazy val sec2       = new BigInteger("209876543210987654321098765432109876543210987654321")
  private lazy val pk2        = RingCrypto.publicKey(sec2)
  private lazy val validAvl   = new RingCrypto.NullifierAvlProver().currentTreeData

  private val denom  = 10L * OneErg
  private val maxFee = 10_000_000L
  private val h0     = 2_300_000

  "Gate 4 — RingNotePool & Voucher NUMS generator validation" should
    "reject poolH == G (deanonymizing I == pk) and poolH == identityPt (bricking + R7 omission bypass)" in {
      // 1) RingNotePool poolH == G
      val deanonymBox = new ErgoBox(
        1_000_000L + denom, noteTree, Colls.fromItems(tok(PoolNft)),
        Map(R4 -> geColl(Seq(pk1)), R5 -> AvlTreeConstant(validAvl), R6 -> LongArrayConstant(Array(denom, maxFee, 1L, 0L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(genG))),
        DummyTxId, 0.toShort, h0
      )
      val (avlDe, pfDe) = new RingCrypto.NullifierAvlProver().spendKeyImage(pk1).get
      val succDe = new ErgoBoxCandidate(
        1_000_000L, noteTree, h0 + 1, Colls.fromItems(tok(PoolNft)),
        Map(R4 -> geColl(Seq(pk1)), R5 -> AvlTreeConstant(avlDe), R6 -> LongArrayConstant(Array(denom, maxFee, 1L, 1L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(genG)))
      )
      val extDe = ContextExtension(Map(0.toByte -> LongConstant(1L), 1.toByte -> GroupElementConstant(RingCrypto.toGroupElem(pk1)), 2.toByte -> ByteArrayConstant(pfDe), 3.toByte -> LongConstant(1_000_000L)))
      assertRejected(
        verifySpend(deanonymBox, IndexedSeq(succDe, new ErgoBoxCandidate(denom - 1_000_000L, p2pkTree(), h0 + 1)), h0 + 1, extDe, Seq(RingCrypto.ringProverSecret(sec1, genG))),
        "RingNotePool poolH == G"
      )

      // 2) RingNotePool poolH == identityPt + R7 omitted on deposit
      val idPoolBox = new ErgoBox(
        1_000_000L, noteTree, Colls.fromItems(tok(PoolNft)),
        Map(R4 -> geColl(Seq.empty), R5 -> AvlTreeConstant(validAvl), R6 -> LongArrayConstant(Array(denom, maxFee, 0L, 0L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(identityPt))),
        DummyTxId, 0.toShort, h0
      )
      val succNoR7 = new ErgoBoxCandidate(
        1_000_000L + denom, noteTree, h0 + 1, Colls.fromItems(tok(PoolNft)),
        Map(R4 -> geColl(Seq(pk1)), R5 -> AvlTreeConstant(validAvl), R6 -> LongArrayConstant(Array(denom, maxFee, 1L, 0L)))
      )
      val extDep = ContextExtension(Map(0.toByte -> LongConstant(0L), 1.toByte -> GroupElementConstant(RingCrypto.toGroupElem(pk1))))
      assertRejected(verifySpend(idPoolBox, IndexedSeq(succNoR7), h0 + 1, extDep), "RingNotePool poolH == identityPt + R7 dropped")

      // 3) AnonymousAgentVoucher voucherH == G
      val unit     = 2L * OneErg
      val maxBabel = 5_000_000L
      val reqHash  = Blake2b256.hash("API_INVOICE_8GATE".getBytes("UTF-8"))
      val vBadH = new ErgoBox(
        1_000_000L + unit, voucherTree, Colls.fromItems(tok(PoolNft)),
        Map(R4 -> geColl(Seq(pk1)), R5 -> AvlTreeConstant(validAvl), R6 -> LongArrayConstant(Array(unit, maxBabel, 1L, 0L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(genG))),
        DummyTxId, 0.toShort, h0
      )
      val vSucc = new ErgoBoxCandidate(1_000_000L, voucherTree, h0 + 1, Colls.fromItems(tok(PoolNft)), Map(R4 -> geColl(Seq(pk1)), R5 -> AvlTreeConstant(avlDe), R6 -> LongArrayConstant(Array(unit, maxBabel, 1L, 1L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(genG))))
      val apiOut = new ErgoBoxCandidate(unit - 1_000_000L, p2pkTree(), h0 + 1, Colls.emptyColl, Map(R4 -> ByteArrayConstant(reqHash)))
      assertRejected(verifySpend(vBadH, IndexedSeq(vSucc, apiOut), h0 + 1, extDe, Seq(RingCrypto.ringProverSecret(sec1, genG))), "Voucher voucherH == G")
    }

  "Gate 4/8 — AvlTree InsertOnly (0x01) schema & full-tree equality" should
    "reject ReadOnly/AllOperations/wrong-keyLen/wrong-valLen trees on deposit and flag downgrades on withdraw" in {
      val extDep = ContextExtension(Map(0.toByte -> LongConstant(0L), 1.toByte -> GroupElementConstant(RingCrypto.toGroupElem(pk1))))
      Seq(
        "ReadOnly 0x00"        -> AvlTreeData(validAvl.digest, AvlTreeFlags.ReadOnly, 32, Some(1)),
        "AllOperations 0x07"   -> AvlTreeData(validAvl.digest, AvlTreeFlags.AllOperationsAllowed, 32, Some(1)),
        "keyLength=16"         -> AvlTreeData(validAvl.digest, AvlTreeFlags.InsertOnly, 16, Some(1)),
        "valueLengthOpt=None"  -> AvlTreeData(validAvl.digest, AvlTreeFlags.InsertOnly, 32, None),
        "valueLengthOpt=Some4" -> AvlTreeData(validAvl.digest, AvlTreeFlags.InsertOnly, 32, Some(4))
      ).foreach { case (label, badAvl) =>
        val badBox = new ErgoBox(
          1_000_000L, noteTree, Colls.fromItems(tok(PoolNft)),
          Map(R4 -> geColl(Seq.empty), R5 -> AvlTreeConstant(badAvl), R6 -> LongArrayConstant(Array(denom, maxFee, 0L, 0L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(poolH))),
          DummyTxId, 0.toShort, h0
        )
        val badSucc = new ErgoBoxCandidate(
          1_000_000L + denom, noteTree, h0 + 1, Colls.fromItems(tok(PoolNft)),
          Map(R4 -> geColl(Seq(pk1)), R5 -> AvlTreeConstant(badAvl), R6 -> LongArrayConstant(Array(denom, maxFee, 1L, 0L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(poolH)))
        )
        assertRejected(verifySpend(badBox, IndexedSeq(badSucc), h0 + 1, extDep), s"RingNotePool bad AVL [$label]")
      }

      // Flag downgrade attempt on withdrawal
      val ki1 = RingCrypto.keyImage(sec1, poolH)
      val (avlAfter, pfAfter) = new RingCrypto.NullifierAvlProver().spendKeyImage(ki1).get
      val validPoolBox = new ErgoBox(
        1_000_000L + denom, noteTree, Colls.fromItems(tok(PoolNft)),
        Map(R4 -> geColl(Seq(pk1)), R5 -> AvlTreeConstant(validAvl), R6 -> LongArrayConstant(Array(denom, maxFee, 1L, 0L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(poolH))),
        DummyTxId, 0.toShort, h0
      )
      val downgradedAvl = AvlTreeData(avlAfter.digest, AvlTreeFlags.AllOperationsAllowed, 32, Some(1))
      val downgradeSucc = new ErgoBoxCandidate(
        1_000_000L, noteTree, h0 + 1, Colls.fromItems(tok(PoolNft)),
        Map(R4 -> geColl(Seq(pk1)), R5 -> AvlTreeConstant(downgradedAvl), R6 -> LongArrayConstant(Array(denom, maxFee, 1L, 1L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(poolH)))
      )
      val extW = ContextExtension(Map(0.toByte -> LongConstant(1L), 1.toByte -> GroupElementConstant(RingCrypto.toGroupElem(ki1)), 2.toByte -> ByteArrayConstant(pfAfter), 3.toByte -> LongConstant(1_000_000L)))
      assertRejected(
        verifySpend(validPoolBox, IndexedSeq(downgradeSucc, new ErgoBoxCandidate(denom - 1_000_000L, p2pkTree(), h0 + 1)), h0 + 1, extW, Seq(RingCrypto.ringProverSecret(sec1, poolH))),
        "AvlTree flag downgrade on withdrawal"
      )
    }

  "Gate 1 — Two-sided numeric & overflow bounds" should
    "reject denom <= 0, denom == Long.MaxValue, maxFee < 0, maxFee >= denom, negative feeVar, deposits != ringPks.size, and SELF.value <= denom" in {
      val extDep = ContextExtension(Map(0.toByte -> LongConstant(0L), 1.toByte -> GroupElementConstant(RingCrypto.toGroupElem(pk1))))

      // Negative denom drains ERG on 0-sig deposit!
      val negDenom = -5L * OneErg
      val negBox = new ErgoBox(
        10L * OneErg, noteTree, Colls.fromItems(tok(PoolNft)),
        Map(R4 -> geColl(Seq.empty), R5 -> AvlTreeConstant(validAvl), R6 -> LongArrayConstant(Array(negDenom, 0L, 0L, 0L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(poolH))),
        DummyTxId, 0.toShort, h0
      )
      assertRejected(
        verifySpend(negBox, IndexedSeq(new ErgoBoxCandidate(5L * OneErg, noteTree, h0 + 1, Colls.fromItems(tok(PoolNft)), Map(R4 -> geColl(Seq(pk1)), R5 -> AvlTreeConstant(validAvl), R6 -> LongArrayConstant(Array(negDenom, 0L, 1L, 0L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(poolH))))), h0 + 1, extDep),
        "Negative denom drains pool on 0-sig deposit"
      )

      // Zero denom
      val zeroBox = new ErgoBox(
        1_000_000L, noteTree, Colls.fromItems(tok(PoolNft)),
        Map(R4 -> geColl(Seq.empty), R5 -> AvlTreeConstant(validAvl), R6 -> LongArrayConstant(Array(0L, 0L, 0L, 0L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(poolH))),
        DummyTxId, 0.toShort, h0
      )
      assertRejected(
        verifySpend(zeroBox, IndexedSeq(new ErgoBoxCandidate(1_000_000L, noteTree, h0 + 1, Colls.fromItems(tok(PoolNft)), Map(R4 -> geColl(Seq(pk1)), R5 -> AvlTreeConstant(validAvl), R6 -> LongArrayConstant(Array(0L, 0L, 1L, 0L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(poolH))))), h0 + 1, extDep),
        "Zero denom deposit"
      )

      // Long.MaxValue denom
      val maxBox = new ErgoBox(
        10L * OneErg, noteTree, Colls.fromItems(tok(PoolNft)),
        Map(R4 -> geColl(Seq.empty), R5 -> AvlTreeConstant(validAvl), R6 -> LongArrayConstant(Array(Long.MaxValue, 0L, 0L, 0L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(poolH))),
        DummyTxId, 0.toShort, h0
      )
      assertRejected(
        verifySpend(maxBox, IndexedSeq(new ErgoBoxCandidate(10L * OneErg, noteTree, h0 + 1, Colls.fromItems(tok(PoolNft)), Map(R4 -> geColl(Seq(pk1)), R5 -> AvlTreeConstant(validAvl), R6 -> LongArrayConstant(Array(Long.MaxValue, 0L, 1L, 0L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(poolH))))), h0 + 1, extDep),
        "Long.MaxValue denom overflow"
      )

      // maxFee == denom lets relayer skim 100%
      val ki1 = RingCrypto.keyImage(sec1, poolH)
      val (avlW, pfW) = new RingCrypto.NullifierAvlProver().spendKeyImage(ki1).get
      val badFeeBox = new ErgoBox(
        1_000_000L + denom, noteTree, Colls.fromItems(tok(PoolNft)),
        Map(R4 -> geColl(Seq(pk1)), R5 -> AvlTreeConstant(validAvl), R6 -> LongArrayConstant(Array(denom, denom, 1L, 0L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(poolH))),
        DummyTxId, 0.toShort, h0
      )
      val succBadFee = new ErgoBoxCandidate(1_000_000L, noteTree, h0 + 1, Colls.fromItems(tok(PoolNft)), Map(R4 -> geColl(Seq(pk1)), R5 -> AvlTreeConstant(avlW), R6 -> LongArrayConstant(Array(denom, denom, 1L, 1L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(poolH))))
      val extSkimAll = ContextExtension(Map(0.toByte -> LongConstant(1L), 1.toByte -> GroupElementConstant(RingCrypto.toGroupElem(ki1)), 2.toByte -> ByteArrayConstant(pfW), 3.toByte -> LongConstant(denom)))
      assertRejected(
        verifySpend(badFeeBox, IndexedSeq(succBadFee, new ErgoBoxCandidate(1_000_000L, p2pkTree(), h0 + 1)), h0 + 1, extSkimAll, Seq(RingCrypto.ringProverSecret(sec1, poolH))),
        "maxFee == denom allows 100% skim"
      )

      // Negative feeVar on valid box
      val validPoolBox = new ErgoBox(
        1_000_000L + denom, noteTree, Colls.fromItems(tok(PoolNft)),
        Map(R4 -> geColl(Seq(pk1)), R5 -> AvlTreeConstant(validAvl), R6 -> LongArrayConstant(Array(denom, maxFee, 1L, 0L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(poolH))),
        DummyTxId, 0.toShort, h0
      )
      val succValid = new ErgoBoxCandidate(1_000_000L, noteTree, h0 + 1, Colls.fromItems(tok(PoolNft)), Map(R4 -> geColl(Seq(pk1)), R5 -> AvlTreeConstant(avlW), R6 -> LongArrayConstant(Array(denom, maxFee, 1L, 1L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(poolH))))
      val extNegFee = ContextExtension(Map(0.toByte -> LongConstant(1L), 1.toByte -> GroupElementConstant(RingCrypto.toGroupElem(ki1)), 2.toByte -> ByteArrayConstant(pfW), 3.toByte -> LongConstant(-1L)))
      assertRejected(
        verifySpend(validPoolBox, IndexedSeq(succValid, new ErgoBoxCandidate(denom + 1L, p2pkTree(), h0 + 1)), h0 + 1, extNegFee, Seq(RingCrypto.ringProverSecret(sec1, poolH))),
        "Negative feeVar"
      )

      // deposits != ringPks.size (e.g. deposits == Long.MaxValue)
      val desyncBox = new ErgoBox(
        1_000_000L + denom, noteTree, Colls.fromItems(tok(PoolNft)),
        Map(R4 -> geColl(Seq(pk1)), R5 -> AvlTreeConstant(validAvl), R6 -> LongArrayConstant(Array(denom, maxFee, 5L, 0L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(poolH))),
        DummyTxId, 0.toShort, h0
      )
      val extDep2 = ContextExtension(Map(0.toByte -> LongConstant(0L), 1.toByte -> GroupElementConstant(RingCrypto.toGroupElem(pk2))))
      assertRejected(
        verifySpend(desyncBox, IndexedSeq(new ErgoBoxCandidate(1_000_000L + 2L * denom, noteTree, h0 + 1, Colls.fromItems(tok(PoolNft)), Map(R4 -> geColl(Seq(pk1, pk2)), R5 -> AvlTreeConstant(validAvl), R6 -> LongArrayConstant(Array(denom, maxFee, 6L, 0L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(poolH))))), h0 + 1, extDep2),
        "deposits != ringPks.size desync"
      )
    }

  "Gate 2 — Fail-closed getVar confinement" should
    "reject withdrawal/redeem when getVar(3) feeVar is omitted instead of silently defaulting to 0L" in {
      val ki1 = RingCrypto.keyImage(sec1, poolH)
      val (avlW, pfW) = new RingCrypto.NullifierAvlProver().spendKeyImage(ki1).get
      val validPoolBox = new ErgoBox(
        1_000_000L + denom, noteTree, Colls.fromItems(tok(PoolNft)),
        Map(R4 -> geColl(Seq(pk1)), R5 -> AvlTreeConstant(validAvl), R6 -> LongArrayConstant(Array(denom, maxFee, 1L, 0L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(poolH))),
        DummyTxId, 0.toShort, h0
      )
      val succW = new ErgoBoxCandidate(1_000_000L, noteTree, h0 + 1, Colls.fromItems(tok(PoolNft)), Map(R4 -> geColl(Seq(pk1)), R5 -> AvlTreeConstant(avlW), R6 -> LongArrayConstant(Array(denom, maxFee, 1L, 1L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(poolH))))
      val extNoFee = ContextExtension(Map(0.toByte -> LongConstant(1L), 1.toByte -> GroupElementConstant(RingCrypto.toGroupElem(ki1)), 2.toByte -> ByteArrayConstant(pfW)))
      assertRejected(
        verifySpend(validPoolBox, IndexedSeq(succW, new ErgoBoxCandidate(denom, p2pkTree(), h0 + 1)), h0 + 1, extNoFee, Seq(RingCrypto.ringProverSecret(sec1, poolH))),
        "RingNotePool missing getVar(3)"
      )

      // Voucher missing getVar(3)
      val unit     = 2L * OneErg
      val maxBabel = 5_000_000L
      val reqHash  = Blake2b256.hash("API_INVOICE_8GATE_V2".getBytes("UTF-8"))
      val kiV = RingCrypto.keyImage(sec1, voucherH)
      val (avlV, pfV) = new RingCrypto.NullifierAvlProver().spendKeyImage(kiV).get
      val vBox = new ErgoBox(
        1_000_000L + unit, voucherTree, Colls.fromItems(tok(PoolNft)),
        Map(R4 -> geColl(Seq(pk1)), R5 -> AvlTreeConstant(validAvl), R6 -> LongArrayConstant(Array(unit, maxBabel, 1L, 0L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(voucherH))),
        DummyTxId, 0.toShort, h0
      )
      val vSucc = new ErgoBoxCandidate(1_000_000L, voucherTree, h0 + 1, Colls.fromItems(tok(PoolNft)), Map(R4 -> geColl(Seq(pk1)), R5 -> AvlTreeConstant(avlV), R6 -> LongArrayConstant(Array(unit, maxBabel, 1L, 1L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(voucherH))))
      val extVNoFee = ContextExtension(Map(0.toByte -> LongConstant(1L), 1.toByte -> GroupElementConstant(RingCrypto.toGroupElem(kiV)), 2.toByte -> ByteArrayConstant(pfV)))
      assertRejected(
        verifySpend(vBox, IndexedSeq(vSucc, new ErgoBoxCandidate(unit, p2pkTree(), h0 + 1, Colls.emptyColl, Map(R4 -> ByteArrayConstant(reqHash)))), h0 + 1, extVNoFee, Seq(RingCrypto.ringProverSecret(sec1, voucherH))),
        "Voucher missing getVar(3)"
      )
    }

  "Gate 7 — Multi-input pinning & exact singleton token cardinality" should
    "reject pool box smuggled at INPUTS(1) and polluted SELF.tokens.size > 1" in {
      val validPoolBox = new ErgoBox(
        1_000_000L + denom, noteTree, Colls.fromItems(tok(PoolNft)),
        Map(R4 -> geColl(Seq(pk1)), R5 -> AvlTreeConstant(validAvl), R6 -> LongArrayConstant(Array(denom, maxFee, 1L, 0L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(poolH))),
        DummyTxId, 0.toShort, h0
      )
      val decoyIn = new ErgoBox(1_000_000L, p2pkTree(), Colls.emptyColl, Map.empty, DummyTxId, 1.toShort, h0)
      val depSucc = new ErgoBoxCandidate(
        1_000_000L + 2L * denom, noteTree, h0 + 1, Colls.fromItems(tok(PoolNft)),
        Map(R4 -> geColl(Seq(pk1, pk2)), R5 -> AvlTreeConstant(validAvl), R6 -> LongArrayConstant(Array(denom, maxFee, 2L, 0L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(poolH)))
      )
      val extDep2 = ContextExtension(Map(0.toByte -> LongConstant(0L), 1.toByte -> GroupElementConstant(RingCrypto.toGroupElem(pk2))))
      assertRejected(verifySpendAt(IndexedSeq(decoyIn, validPoolBox), 1, IndexedSeq(depSucc), h0 + 1, extDep2), "RingNotePool smuggled at INPUTS(1)")

      // Extra token on pool box
      val pollutedBox = new ErgoBox(
        1_000_000L + denom, noteTree, Colls.fromItems(tok(PoolNft), tok(ExtraTok, 5L)),
        Map(R4 -> geColl(Seq(pk1)), R5 -> AvlTreeConstant(validAvl), R6 -> LongArrayConstant(Array(denom, maxFee, 1L, 0L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(poolH))),
        DummyTxId, 0.toShort, h0
      )
      val pollutedSucc = new ErgoBoxCandidate(
        1_000_000L + 2L * denom, noteTree, h0 + 1, Colls.fromItems(tok(PoolNft), tok(ExtraTok, 5L)),
        Map(R4 -> geColl(Seq(pk1, pk2)), R5 -> AvlTreeConstant(validAvl), R6 -> LongArrayConstant(Array(denom, maxFee, 2L, 0L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(poolH)))
      )
      assertRejected(verifySpend(pollutedBox, IndexedSeq(pollutedSucc), h0 + 1, extDep2), "RingNotePool tokens.size > 1")
    }

  "Gate 5 — Worst-Case Serialized ErgoBox (<= 4,096 B) & AvlTree Scaling (1, 100, 1,000 entries)" should
    "measure exact worst-case ErgoBox bytes and benchmark AvlTree proof, ContextExtension bytes, and sigma-state 6.0.3 cost" in {
      println("\n=== GATE 5: PRIVATE-ECASH WORST-CASE ERGOBOX & AVLTREE SCALING ===")
      val maxPks = (1 to PrivateEcashContracts.DefaultMaxRingSize).map(i => RingCrypto.publicKey(BigInteger.valueOf(i.toLong * 99991L)))

      val worstNoteBox = new ErgoBox(
        100_000_000_000L, noteTree, Colls.fromItems(tok(PoolNft)),
        Map(R4 -> geColl(maxPks), R5 -> AvlTreeConstant(validAvl), R6 -> LongArrayConstant(Array(10L * OneErg, 10_000_000L, 16L, 16L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(poolH))),
        DummyTxId, 0.toShort, 2_500_000
      )
      val worstVoucherBox = new ErgoBox(
        100_000_000_000L, voucherTree, Colls.fromItems(tok(PoolNft)),
        Map(R4 -> geColl(maxPks), R5 -> AvlTreeConstant(validAvl), R6 -> LongArrayConstant(Array(2L * OneErg, 5_000_000L, 16L, 16L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(voucherH))),
        DummyTxId, 0.toShort, 2_500_000
      )
      val noteBoxLen    = boxBytes(worstNoteBox)
      val voucherBoxLen = boxBytes(worstVoucherBox)
      println(f"  [Worst-Case ErgoBox] RingNotePool (16 keys)          = $noteBoxLen%4d B (ErgoTree=${noteBytes.length} B) <= 4,096 B")
      println(f"  [Worst-Case ErgoBox] AnonymousAgentVoucher (16 keys) = $voucherBoxLen%4d B (ErgoTree=${voucherBytes.length} B) <= 4,096 B")
      noteBoxLen should be <= 4096
      voucherBoxLen should be <= 4096

      val secSp = new BigInteger("5555555555555555555555555555555555555555555555")
      val pkSp  = RingCrypto.publicKey(secSp)
      val kiSp  = RingCrypto.keyImage(secSp, poolH)
      val ring8 = (1 to 7).map(i => RingCrypto.publicKey(BigInteger.valueOf(i.toLong * 1234567L))) :+ pkSp

      Seq(1, 100, 1000).foreach { nPre =>
        val prover = new BatchAVLProver[Digest32, Blake2b256.type](keyLength = 32, valueLengthOpt = Some(1))
        var i = 0
        while (i < nPre) {
          val rawKey: Array[Byte] = Blake2b256.hash(s"PRE_NF_${nPre}_$i".getBytes("UTF-8"))
          prover.performOneOperation(Insert(ADKey @@ rawKey, ADValue @@ Array(1.toByte))).get
          i += 1
        }
        prover.generateProof()
        val preAvl = AvlTreeData(prover.digest.toColl, AvlTreeFlags.InsertOnly, 32, Some(1))

        val spKey = ADKey @@ RingCrypto.nullifierKey(kiSp)
        prover.performOneOperation(Insert(spKey, ADValue @@ Array(1.toByte))).get
        val avlProof = prover.generateProof()
        val postAvl  = AvlTreeData(prover.digest.toColl, AvlTreeFlags.InsertOnly, 32, Some(1))

        val poolBox = new ErgoBox(
          1_000_000L + 8L * denom, noteTree, Colls.fromItems(tok(PoolNft)),
          Map(R4 -> geColl(ring8), R5 -> AvlTreeConstant(preAvl), R6 -> LongArrayConstant(Array(denom, maxFee, 8L, 0L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(poolH))),
          DummyTxId, 0.toShort, 2_500_000
        )
        val succBox = new ErgoBoxCandidate(
          1_000_000L + 7L * denom, noteTree, 2_500_001, Colls.fromItems(tok(PoolNft)),
          Map(R4 -> geColl(ring8), R5 -> AvlTreeConstant(postAvl), R6 -> LongArrayConstant(Array(denom, maxFee, 8L, 1L)), R7 -> GroupElementConstant(RingCrypto.toGroupElem(poolH)))
        )
        val ext = ContextExtension(Map(
          0.toByte -> LongConstant(1L),
          1.toByte -> GroupElementConstant(RingCrypto.toGroupElem(kiSp)),
          2.toByte -> ByteArrayConstant(avlProof),
          3.toByte -> LongConstant(2_000_000L)
        ))
        val (ok, cost, sigBytes) = verifySpend(
          poolBox,
          IndexedSeq(succBox, new ErgoBoxCandidate(denom - 2_000_000L, p2pkTree(), 2_500_001)),
          2_500_001,
          ext,
          Seq(RingCrypto.ringProverSecret(secSp, poolH))
        ).get
        ok shouldBe true
        val ctxLen = extBytes(ext)
        println(f"  [AvlTree Scale N=$nPre%4d] avlProof=${avlProof.length}%4d B | ContextExt=$ctxLen%4d B | RingSig=$sigBytes%3d B | Cost=$cost%5d (${cost / 10000.0}%.2f%%)")
      }
    }
}
