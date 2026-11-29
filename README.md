# Ergo Private eCash — Native Linkable Ring Signatures & Anonymous AI Agent Vouchers

> **Zero-SNARK, zero-trusted-setup Linkable Ring Signature (LRS) privacy pools and gasless anonymous AI agent API vouchers running natively on Ergo Sigma v6 (`treeVersion = 3`).**

[![CI](https://github.com/a-shannon/ergo-private-ecash/actions/workflows/ci.yml/badge.svg)](https://github.com/a-shannon/ergo-private-ecash/actions/workflows/ci.yml)
[![Privacy Visualizer](https://img.shields.io/badge/Interactive-Privacy%20Visualizer-10b981)](https://a-shannon.github.io/ergo-private-ecash/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## Native Linkable Ring Signatures in 5 Lines of ErgoScript

Standard ring OR proofs (`proveDlog(pk_0) || ... || proveDlog(pk_k)`) hide who signed, but cannot prevent the same key from spending twice without revealing which key spent. Ergo solves this **natively with zero SNARKs** by combining a Nothing-Up-My-Sleeve secondary `secp256k1` generator `H` (unknown `log_G(H)`), deterministic **Key Images** (`I = x · H`), native Chaum-Pedersen `proveDHTuple`, `atLeast(1, ...)`, and a 33-byte **`AvlTree InsertOnly (0x01)`** nullifier set:

```scala
// Proves in zero knowledge: exists i in ring : log_G(pk_i) == log_H(keyImage)
atLeast(1, ringPks.map({ (pk: GroupElement) =>
  proveDHTuple(groupGenerator, poolH, pk, keyImage)
}))
```

- **Unlinkable Spend:** Ergo's native Sigma `CTHRESHOLD(1, ...)` protocol simulates the `N - 1` decoy `proveDHTuple` branches so no observer can distinguish which ring member withdrew.
- **Unforgeable Double-Spend Prevention:** Each secret `x` has **exactly one** valid key image `I = x · H`. Inserting `blake2b256(I.getEncoded)` into `AvlTree InsertOnly (0x01)` guarantees every depositor withdraws at most once—and cannot fabricate a second key image.
- **Gasless Relayer / Babel Fee Output:** The withdrawer can allocate `relayerFee <= maxRelayerFee` directly from the withdrawn note so a relayer pays miner fees without the spender ever attaching a personal fee-paying ERG UTXO.

---

## Two Plain-Purpose Privacy Contracts

| Contract | Plain Role | ErgoTree Size | Worst-Case `ErgoBox` | Measured Proof Size & Sigma v6 Block Cost |
| :--- | :--- | ---: | ---: | ---: |
| **`RingNotePool`** | Fixed-denomination ERG eCash pool (up to 16 ring members per pool). Enforces non-identity/non-`G` NUMS `poolH`, `InsertOnly (0x01)` AVL+ schema (`keyLen=32, valLen=1`), two-sided `denom`/`maxFee`/`deposits` bounds, `INPUTS(0)` pinning, native 1-of-N Linkable Ring Signatures (`I = x·H`), and bounded gasless relayer fee. | **753 B** (hardened v2; `#670,421` live v1 = `574 B`) | **1,446 B** (`<= 4,096 B`) | Deposit: **483** (`0.05%` of 1M)<br>1-of-8 Anon Withdraw: **448 B proof**, **6,352** (`0.64%` of 1M) |
| **`AnonymousAgentVoucher`** | Unlinkable API / machine-payment voucher pool for AI agents. Redeems fixed-unit credits anonymously to any service provider while enforcing an on-chain 32-byte `OUTPUTS(1).R4 = serviceRequestHash` receipt, `InsertOnly (0x01)` AVL+ schema, and bounded Babel/relayer fee. | **778 B** | **1,471 B** (`<= 4,096 B`) | 1-of-4 Gasless API Redeem: **224 B proof**, **3,492** (`0.35%` of 1M) |

> **8-Gate Hardening & Scaling Benchmarks (`sigma-state 6.0.3`):**
> - **AST Verification (`ErgoTreeAstAnalyzer`):** `0 ERROR(s)` across both compiled contracts.
> - **`AvlTree` Scaling (1-of-8 `RingNotePool` Withdraw):** `N=1`: `102 B` proof / `150 B` ContextExt / `6,352` cost (`0.64%`); `N=100`: `306 B` proof / `355 B` ContextExt / `6,365` cost (`0.64%`); `N=1,000`: `409 B` proof / `458 B` ContextExt / `6,373` cost (`0.64%`).
> - **Reference Node Parity:** Verified against official Ergo v6 reference compiler (`treeVersion = 3`); live Block `#672,939` Testnet proofs below run the exact hardened v2 (`753 B`) `RingNotePool` bytecode (superseding the earlier `#670,421` v1 `574 B` deployment).

---

## Live On-Chain Ergo Testnet Proofs (Hardened v2 `753 B` Mined in Block `#672,939`!)

Not just local simulations — our **8-member hardened v2 `RingNotePool` (`753 B` ErgoTree with `poolH != G`, `InsertOnly` 4-field AVL+, `INPUTS(0)` pin & two-sided bounds; Singleton NFT `2c5c8b5ff6d970b52da9cef86d20787a4cf9b2aff0fd3dbe5a9c3204e4f1898f`)** was deployed, funded, and anonymously withdrawn live on `ergo-6.1.3` Testnet Block **`#672,939`**, AND a live **Double-Spend Attack** replaying the exact same Key Image was rejected directly by the Testnet node!

| Step | Action | Mined Block | Sigma v6 Cost | Proof Size | Ergo Testnet TxId |
| :--- | :--- | :---: | ---: | ---: | :--- |
| **V2-ECASH-1** | Mint Hardened v2 Pool NFT & Seed 7 Keys (`0.72 tERG`) | `#672,939` | `403` (`0.04%`) | `56 B` | [`bfc5b9dc…953b1ef9`](https://testnet.ergoplatform.com/en/transactions/bfc5b9dcd94a040243be03338a7386a13164318426a8dcd214ac76ee953b1ef9) |
| **V2-ECASH-2** | Deposit `#8` (`mode=0L`, completes 8-member ring) | `#672,939` | `617` (`0.06%`) | **`0 B`** (pool in) | [`c52b9a1c…16aaa9906`](https://testnet.ergoplatform.com/en/transactions/c52b9a1c1b29923313b29e397c8493273be351df477e80a292d281f16aaa9906) |
| **V2-ECASH-3** | **1-of-8 Gasless Anon Ring Withdraw (`mode=1L`, 0 SNARKs!)** | `#672,939` | **`6,352` (`0.64%`)** | **`448 B`** (`proveDHTuple` + `InsertOnly AVL+`) | [`c4d72fb2…7a74fac7d`](https://testnet.ergoplatform.com/en/transactions/c4d72fb22abdc50d9f88ca5e1a7be9067a91ecef5db05e75e9d231c7a74fac7d) |
| **V2-ECASH-NEG** | **Live Double-Spend Attack (Same Key Image)** | Rejected | Blocked | **`HTTP 400`** | Live `ergo-6.1.3` node rejected (`Scripts of all transaction inputs should pass verification`) |

*(Earlier v1 `574 B` Block `#670,421` proofs remain archived on-chain: [`b3951227…`](https://testnet.ergoplatform.com/en/transactions/b3951227e2646cc3cb7976f7fae86629116ea9b6b760ecad543fe5a27bffcacc), [`28da3937…`](https://testnet.ergoplatform.com/en/transactions/28da39374192fe6be00743bd3250fc3f288ae006d1079f7e556e1834efb85e31), [`999156e1…`](https://testnet.ergoplatform.com/en/transactions/999156e140b20b744254fa02ecb7e4c8d09f02fa0b7b42c6dddd0bf7060cd1a6).)*

---

## Live Interactive Privacy Visualizer & 100% Pure-JS Browser Ring Prover

Explore **[Live Testnet Ring Mini-App & Privacy Visualizer](https://a-shannon.github.io/ergo-private-ecash/)**:
- **Zero-Dependency Pure-JS Browser 1-of-N Ring Prover ([`docs/ergo-ring-prover.js`](docs/ergo-ring-prover.js) + [`docs/ergo-avl-prover.js`](docs/ergo-avl-prover.js)):** implements `secp256k1`, deterministic NUMS `deriveNumsGenerator`, `InsertOnly (0x01)` `BatchAVLProver`, `UnsignedErgoLikeTransaction.bytesToSign`, and native Ergo `COR(proveDHTuple)` Fiat-Shamir proofs (`448 B` for 1-of-8) completely in pure JavaScript — **verified `TRUE` directly inside Ergo's real Scala `SigmaPropVerifier 6.0.3` in CI (`JsRingProverParitySpec`)!**
- **Live Testnet Deposit & Gasless Anon Withdraw:** inspect the live hardened v2 Block `#672,939` `RingNotePool`, deposit a fresh ephemeral note via **Nautilus EIP-12** (`0 B` pool proof), or sign & broadcast a **gasless 1-of-N anonymous withdrawal** right in your browser (zero Nautilus prompt on withdrawal, zero personal fee-UTXO linkage!).
- Toggle between **Public Blockchain Observer View** (flat `1/8 = 12.5%` uniform uncertainty) and **Private Spender View**, and test all 5 adversarial attacks live.

---

## Quick Start

```bash
# Run all Linkable Ring Signature & Anonymous Agent Voucher suites
sbt test

# Compile contracts, print mainnet P2S addresses & derived NUMS generator H
sbt "run demo"

# Optional: Verify 2/2 byte-for-byte parity against a local Ergo v6 reference node
sbt "run node-parity http://127.0.0.1:9052"
```

---

## Honest Privacy Boundaries & Limitations

Real cryptographic privacy demands honesty about what is *and isn't* hidden:
1. **Bounded Anonymity Set (`<= 16` per Pool Box):** Unlike SNARK-based accumulators (e.g. shielded Merkle trees of thousands of notes), native Sigma ring proofs scale linearly (`56 B` and `~770` cost per ring member). A 16-member ring gives `1-in-16` cryptographic unlinkability per pool without SNARKs; chaining multiple pool hops or larger ring partitions multiplies the set.
2. **Metadata & Timing Correlation:** On-chain ring signatures do **not** defeat network-level IP correlation, immediate deposit-then-withdraw timing attacks, or unique non-standard relayer fees. Always use fixed denominations, wait for ring accumulation, and route submissions through an independent relayer / Tor.
3. **Reference Status:** This repository is a reference specification, executable Sigma v6 test suite, and educational visualizer; it is **not** externally audited or deployed with live mainnet funds.

## License

MIT — see [LICENSE](LICENSE).
