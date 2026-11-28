package ergo.ecash

import scorex.crypto.hash.Blake2b256
import scorex.util.encode.Base16
import java.net.URI
import java.net.http.{HttpClient, HttpRequest, HttpResponse}
import java.time.Duration

/**
  * CLI for `ergo-private-ecash`:
  *   - `demo`: compiles both Sigma v6 Linkable Ring Signature contracts and prints sizes & mainnet P2S addresses.
  *   - `node-parity <nodeBaseUrl>`: verifies 2/2 byte-for-byte parity against an official Ergo v6 node.
  */
object PrivateEcashApp {

  val TemplateSentinelNftHex: String =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

  def main(args: Array[String]): Unit = {
    args.headOption.getOrElse("demo").toLowerCase match {
      case "demo"               => runDemo()
      case "print-js-templates" => runPrintJsTemplates()
      case "node-parity"        => runNodeParity(args.drop(1))
      case other =>
        System.err.println(s"Unknown command: $other (expected demo | print-js-templates | node-parity <url>)")
        sys.exit(1)
    }
  }

  private def runPrintJsTemplates(): Unit = {
    val sentinel = Base16.decode(TemplateSentinelNftHex).get
    val (_, poolBytes) = PrivateEcashContracts.compileV6(PrivateEcashContracts.RingNotePoolScript, PrivateEcashContracts.poolEnv(sentinel))
    val poolHex = Base16.encode(poolBytes)
    val count = poolHex.sliding(TemplateSentinelNftHex.length).count(_ == TemplateSentinelNftHex)
    require(count == 1, s"Expected sentinel once in RingNotePool, got $count")

    val poolH = RingCrypto.deriveNumsGenerator("ERGO_RING_NOTE_POOL_10ERG_V1")
    val g     = RingCrypto.Generator
    val pk1   = RingCrypto.publicKey(java.math.BigInteger.valueOf(7L))
    val ki1   = RingCrypto.keyImage(java.math.BigInteger.valueOf(7L), poolH)
    val dht   = sigma.data.ProveDHTuple(g, poolH, pk1, ki1)
    val propTree  = sigma.ast.ErgoTree.withSegregation(sigma.ast.ErgoTree.ZeroHeader, sigma.ast.SigmaPropConstant(dht))
    val propBytes = sigma.serialization.ErgoTreeSerializer.DefaultSerializer.serializeErgoTree(propTree)
    val threshId  = sigmastate.ConjectureType.ThresholdConjecture.id
    val orId      = sigmastate.ConjectureType.OrConjecture.id

    println(s"RING_POOL_TEMPLATE_HEX=$poolHex")
    println(s"POOL_H_HEX=${Base16.encode(RingCrypto.encodedPoint(poolH))}")
    println(s"DHT_PROP_LEN=${propBytes.length}")
    println(s"DHT_PROP_HEX=${Base16.encode(propBytes)}")
    println(s"THRESH_ID=$threshId")
    println(s"OR_ID=$orId")
  }

  private def runDemo(): Unit = {
    println("========================================================================================")
    println("  ERGO PRIVATE ECASH — LINKABLE RING SIGNATURES & AGENT VOUCHERS (Sigma v6, treeVer=3)")
    println("========================================================================================")
    val nft = Blake2b256.hash("PRIVATE_ECASH_DEMO_NFT_V1".getBytes("UTF-8"))
    val specs = Seq(
      "RingNotePool"          -> PrivateEcashContracts.compileV6(PrivateEcashContracts.RingNotePoolScript, PrivateEcashContracts.poolEnv(nft)),
      "AnonymousAgentVoucher" -> PrivateEcashContracts.compileV6(PrivateEcashContracts.AnonymousAgentVoucherScript, PrivateEcashContracts.poolEnv(nft))
    )
    specs.foreach { case (name, (tree, bytes)) =>
      println(f"  [$name%-22s] ErgoTree = ${bytes.length}%4d B | Mainnet P2S: ${PrivateEcashContracts.p2sAddress(tree, mainnet = true).take(28)}...")
    }
    val poolH = RingCrypto.deriveNumsGenerator("ERGO_RING_NOTE_POOL_10ERG_V1")
    println(s"  NUMS Pool Generator H (unknown log_G(H)): ${Base16.encode(RingCrypto.encodedPoint(poolH))}")
  }

  private def jsonString(s: String): String =
    "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "") + "\""

  private def runNodeParity(args: Array[String]): Unit = {
    val nodeUrl = args.headOption.getOrElse("http://127.0.0.1:9052").stripSuffix("/")
    val nftHex  = Base16.encode(Blake2b256.hash("PRIVATE_ECASH_DEMO_NFT_V1".getBytes("UTF-8")))

    val noteSrc =
      s"""{
         |  val poolNftId   = fromBase16("$nftHex")
         |  val maxRingSize = 16
         |${PrivateEcashContracts.RingNotePoolScript.stripPrefix("{")}""".stripMargin

    val voucherSrc =
      s"""{
         |  val poolNftId   = fromBase16("$nftHex")
         |  val maxRingSize = 16
         |${PrivateEcashContracts.AnonymousAgentVoucherScript.stripPrefix("{")}""".stripMargin

    val contracts = Seq("RingNotePool" -> noteSrc, "AnonymousAgentVoucher" -> voucherSrc)
    val client    = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build()
    contracts.foreach { case (name, src) =>
      val (localTree, localBytes) = PrivateEcashContracts.compileV6(src)
      val localHex                = Base16.encode(localBytes)
      val localAddr               = PrivateEcashContracts.p2sAddress(localTree, mainnet = false)

      val req1 = HttpRequest
        .newBuilder(URI.create(s"$nodeUrl/script/p2sAddress"))
        .timeout(Duration.ofSeconds(10))
        .header("Content-Type", "application/json")
        .POST(HttpRequest.BodyPublishers.ofString(s"""{"source": ${jsonString(src)}, "treeVersion": 3}"""))
        .build()
      val res1 = client.send(req1, HttpResponse.BodyHandlers.ofString())
      require(res1.statusCode() == 200, s"/script/p2sAddress HTTP ${res1.statusCode()}: ${res1.body()}")
      val nodeAddr = """"address"\s*:\s*"([^"]+)"""".r.findFirstMatchIn(res1.body()).get.group(1)

      val req2 = HttpRequest.newBuilder(URI.create(s"$nodeUrl/script/addressToTree/$nodeAddr")).GET().build()
      val res2 = client.send(req2, HttpResponse.BodyHandlers.ofString())
      require(res2.statusCode() == 200, s"/script/addressToTree HTTP ${res2.statusCode()}: ${res2.body()}")
      val nodeTreeHex = """"tree"\s*:\s*"([0-9a-fA-F]+)"""".r.findFirstMatchIn(res2.body()).get.group(1)

      val exact = nodeTreeHex.equalsIgnoreCase(localHex) && nodeAddr == localAddr
      println(f"  [$name%-22s] exactByteMatch=$exact%-5s | bytes=${localBytes.length}%4d | testnetP2S=${nodeAddr.take(24)}...")
      require(exact, s"Parity mismatch for $name!")
    }
    println("ALL 2/2 PRIVATE ECASH CONTRACTS VERIFIED 100% BYTE-FOR-BYTE AGAINST OFFICIAL ERGO v6 REFERENCE NODE!")
  }
}
