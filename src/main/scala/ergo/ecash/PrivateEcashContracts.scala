package ergo.ecash

import org.ergoplatform.ErgoAddressEncoder
import sigma.Extensions.ArrayOps
import sigma.VersionContext
import sigma.ast.ErgoTree
import sigma.ast.syntax._
import sigma.compiler.SigmaCompiler
import sigma.compiler.ir.CompiletimeIRContext
import sigma.data.CAnyValue
import sigma.serialization.ErgoTreeSerializer
import sigmastate.interpreter.Interpreter.ScriptEnv

/**
  * Zero-SNARK Linkable Ring Signature Private eCash & Anonymous AI Agent Vouchers on Ergo Sigma v6 (`treeVersion = 3`).
  *
  * Two plain-purpose privacy contracts powered natively by Ergo's `atLeast(1, ring.map(proveDHTuple))` + `AvlTree InsertOnly (0x01)`:
  *   1. `RingNotePoolScript`:
  *        Fixed-denomination ERG eCash pool where up to `maxRingSize` depositors lock equal ERG notes
  *        under fresh `secp256k1` keys and later withdraw anonymously via native Linkable Ring Signatures
  *        (`I = x * H_pool`) with InsertOnly AVL+ nullifier double-spend prevention and gasless relayer fees.
  *   2. `AnonymousAgentVoucherScript`:
  *        Unlinkable API / machine-payment credit pool allowing AI agents to redeem fixed-unit vouchers
  *        for service providers with an on-chain `R4 = serviceRequestHash` receipt and Babel/relayer fee
  *        support (zero personal fee-UTXO linkage).
  */
object PrivateEcashContracts {

  val DefaultMaxRingSize: Int = 16

  def compileV6(source: String, env: ScriptEnv = Map.empty): (ErgoTree, Array[Byte]) = {
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      implicit val IR: CompiletimeIRContext = new CompiletimeIRContext
      val compiler = SigmaCompiler(ErgoAddressEncoder.MainnetNetworkPrefix)
      val compiled = compiler.compile(env, source)
      val prop     = compiled.buildTree.asSigmaProp
      val header   = ErgoTree.headerWithVersion(ErgoTree.ConstantSegregationHeader, VersionContext.V6SoftForkVersion)
      val tree     = ErgoTree.fromProposition(header, prop)
      val bytes    = ErgoTreeSerializer.DefaultSerializer.serializeErgoTree(tree)
      (tree, bytes)
    }
  }

  def p2sAddress(tree: ErgoTree, mainnet: Boolean): String = {
    val prefix = if (mainnet) ErgoAddressEncoder.MainnetNetworkPrefix else ErgoAddressEncoder.TestnetNetworkPrefix
    ErgoAddressEncoder(prefix).fromProposition(tree).get.toString
  }

  // =================================================================================================
  // 1. RING NOTE POOL (Fixed-Denomination Linkable Ring Signature Private eCash)
  // =================================================================================================
  val RingNotePoolScript: String =
    """{
      |  // tokens(0): (poolNftId, 1L)
      |  // R4: Coll[GroupElement] — anonymity ring of deposited public keys (<= maxRingSize)
      |  // R5: AvlTree (InsertOnly 0x01, key=32B blake2b256(keyImage.getEncoded), val=1B 0x01)
      |  // R6: Coll(denomination, maxRelayerFee, totalDeposits, totalWithdrawals)
      |  // R7: GroupElement — NUMS secondary generator `poolH` (unknown log_G(poolH))
      |  val hasNft      = SELF.tokens.size > 0 && SELF.tokens(0)._1 == poolNftId && SELF.tokens(0)._2 == 1L
      |  val ringPks     = SELF.R4[Coll[GroupElement]].get
      |  val nullifiers  = SELF.R5[AvlTree].get
      |  val meta        = SELF.R6[Coll[Long]].get
      |  val poolH       = SELF.R7[GroupElement].get
      |
      |  val stateOk     = hasNft && meta.size == 4 && OUTPUTS.size >= 1
      |  val denom       = meta(0)
      |  val maxFee      = meta(1)
      |  val deposits    = meta(2)
      |  val withdrawals = meta(3)
      |  val identityPt  = groupGenerator.exp(0.toBigInt)
      |
      |  val succ        = OUTPUTS(0)
      |  val succCoreOk  =
      |    stateOk &&
      |    succ.propositionBytes == SELF.propositionBytes &&
      |    succ.tokens == SELF.tokens &&
      |    succ.R4[Coll[GroupElement]].isDefined &&
      |    succ.R5[AvlTree].isDefined &&
      |    succ.R6[Coll[Long]].isDefined &&
      |    succ.R7[GroupElement].getOrElse(identityPt) == poolH
      |
      |  val mode        = getVar[Long](0).getOrElse(-1L)
      |  val ptVar       = getVar[GroupElement](1).getOrElse(identityPt)
      |  val proofVar    = getVar[Coll[Byte]](2).getOrElse(Coll[Byte]())
      |  val feeVar      = getVar[Long](3).getOrElse(0L)
      |
      |  // Branch 0: Deposit fixed denomination ERG + register a fresh non-identity, non-duplicate public key
      |  val isDeposit =
      |    succCoreOk &&
      |    mode == 0L &&
      |    ringPks.size < maxRingSize &&
      |    ptVar != identityPt &&
      |    !(ringPks.exists({ (p: GroupElement) => p == ptVar })) &&
      |    succ.value >= SELF.value + denom &&
      |    succ.R4[Coll[GroupElement]].get == (ringPks ++ Coll(ptVar)) &&
      |    succ.R5[AvlTree].get == nullifiers &&
      |    succ.R6[Coll[Long]].get == Coll(denom, maxFee, deposits + 1L, withdrawals)
      |
      |  // Branch 1: Anonymous Linkable-Ring Withdrawal (1-of-N proveDHTuple + InsertOnly AVL+ Nullifier!)
      |  val withdrawStateOk = if (succCoreOk && mode == 1L && ringPks.size >= 1 && withdrawals < deposits && OUTPUTS.size >= 2) {
      |    val kiValid   = ptVar != identityPt && feeVar >= 0L && feeVar <= maxFee
      |    if (kiValid) {
      |      val nfKey     = blake2b256(ptVar.getEncoded)
      |      val nextTreeO = nullifiers.insert(Coll((nfKey, Coll(1.toByte))), proofVar)
      |      val payout    = OUTPUTS(1)
      |      nextTreeO.isDefined &&
      |      succ.value >= SELF.value - denom &&
      |      payout.value >= denom - feeVar &&
      |      succ.R4[Coll[GroupElement]].get == ringPks &&
      |      succ.R5[AvlTree].get == nextTreeO.get &&
      |      succ.R6[Coll[Long]].get == Coll(denom, maxFee, deposits, withdrawals + 1L)
      |    } else false
      |  } else false
      |
      |  // Zero-SNARK Linkable Ring Signature: proves exists i in ring : log_G(pk_i) == log_{poolH}(keyImage)
      |  val ringSigProp =
      |    if (withdrawStateOk) {
      |      atLeast(1, ringPks.map({ (pk: GroupElement) =>
      |        proveDHTuple(groupGenerator, poolH, pk, ptVar)
      |      }))
      |    } else sigmaProp(false)
      |
      |  sigmaProp(isDeposit) || ringSigProp
      |}""".stripMargin

  // =================================================================================================
  // 2. ANONYMOUS AGENT VOUCHER (Unlinkable AI Agent API Credits + Gasless Babel/Relayer Fee)
  // =================================================================================================
  val AnonymousAgentVoucherScript: String =
    """{
      |  // tokens(0): (voucherPoolNftId, 1L)
      |  // R4: Coll[GroupElement] — ring of funded agent voucher public keys (<= maxRingSize)
      |  // R5: AvlTree (InsertOnly 0x01, key=32B blake2b256(voucherKeyImage.getEncoded), val=1B 0x01)
      |  // R6: Coll(voucherUnit, maxBabelFee, issuedCount, redeemedCount)
      |  // R7: GroupElement — NUMS secondary generator `voucherH`
      |  val hasNft      = SELF.tokens.size > 0 && SELF.tokens(0)._1 == poolNftId && SELF.tokens(0)._2 == 1L
      |  val ringPks     = SELF.R4[Coll[GroupElement]].get
      |  val usedSet     = SELF.R5[AvlTree].get
      |  val meta        = SELF.R6[Coll[Long]].get
      |  val voucherH    = SELF.R7[GroupElement].get
      |
      |  val stateOk     = hasNft && meta.size == 4 && OUTPUTS.size >= 1
      |  val unit        = meta(0)
      |  val maxBabel    = meta(1)
      |  val issued      = meta(2)
      |  val redeemed    = meta(3)
      |  val identityPt  = groupGenerator.exp(0.toBigInt)
      |
      |  val succ        = OUTPUTS(0)
      |  val succCoreOk  =
      |    stateOk &&
      |    succ.propositionBytes == SELF.propositionBytes &&
      |    succ.tokens == SELF.tokens &&
      |    succ.R4[Coll[GroupElement]].isDefined &&
      |    succ.R5[AvlTree].isDefined &&
      |    succ.R6[Coll[Long]].isDefined &&
      |    succ.R7[GroupElement].getOrElse(identityPt) == voucherH
      |
      |  val mode        = getVar[Long](0).getOrElse(-1L)
      |  val ptVar       = getVar[GroupElement](1).getOrElse(identityPt)
      |  val proofVar    = getVar[Coll[Byte]](2).getOrElse(Coll[Byte]())
      |  val babelFee    = getVar[Long](3).getOrElse(0L)
      |
      |  // Branch 0: Fund a new anonymous AI agent voucher (+unit ERG)
      |  val isFund =
      |    succCoreOk &&
      |    mode == 0L &&
      |    ringPks.size < maxRingSize &&
      |    ptVar != identityPt &&
      |    !(ringPks.exists({ (p: GroupElement) => p == ptVar })) &&
      |    succ.value >= SELF.value + unit &&
      |    succ.R4[Coll[GroupElement]].get == (ringPks ++ Coll(ptVar)) &&
      |    succ.R5[AvlTree].get == usedSet &&
      |    succ.R6[Coll[Long]].get == Coll(unit, maxBabel, issued + 1L, redeemed)
      |
      |  // Branch 1: Gasless Anonymous API Redemption with on-chain 32B `serviceRequestHash` receipt on OUTPUTS(1).R4!
      |  val redeemStateOk = if (succCoreOk && mode == 1L && ringPks.size >= 1 && redeemed < issued && OUTPUTS.size >= 2) {
      |    val apiPay    = OUTPUTS(1)
      |    val reqHash   = apiPay.R4[Coll[Byte]].getOrElse(Coll[Byte]())
      |    val kiValid   = ptVar != identityPt && babelFee >= 0L && babelFee <= maxBabel && reqHash.size == 32
      |    if (kiValid) {
      |      val nfKey     = blake2b256(ptVar.getEncoded)
      |      val nextTreeO = usedSet.insert(Coll((nfKey, Coll(1.toByte))), proofVar)
      |      nextTreeO.isDefined &&
      |      succ.value >= SELF.value - unit &&
      |      apiPay.value >= unit - babelFee &&
      |      succ.R4[Coll[GroupElement]].get == ringPks &&
      |      succ.R5[AvlTree].get == nextTreeO.get &&
      |      succ.R6[Coll[Long]].get == Coll(unit, maxBabel, issued, redeemed + 1L)
      |    } else false
      |  } else false
      |
      |  val agentRingProp =
      |    if (redeemStateOk) {
      |      atLeast(1, ringPks.map({ (pk: GroupElement) =>
      |        proveDHTuple(groupGenerator, voucherH, pk, ptVar)
      |      }))
      |    } else sigmaProp(false)
      |
      |  sigmaProp(isFund) || agentRingProp
      |}""".stripMargin

  def poolEnv(poolNftId: Array[Byte], maxRingSize: Int = DefaultMaxRingSize): ScriptEnv =
    Map(
      "poolNftId"   -> CAnyValue(poolNftId.toColl),
      "maxRingSize" -> CAnyValue(maxRingSize)
    )
}
