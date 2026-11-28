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

| Contract | Plain Role | ErgoTree Size | Measured Proof Size & Sigma v6 Block Cost |
| :--- | :--- | ---: | ---: |
| **`RingNotePool`** | Fixed-denomination ERG eCash pool (up to 16 ring members per pool). Enforces non-identity & unique deposit keys, native 1-of-N Linkable Ring Signatures (`I = x·H`), `InsertOnly (0x01)` AVL+ nullifier insertion, and bounded gasless relayer fee. | **574 B** | Deposit: **363** (`0.04%` of 1M)<br>1-of-8 Anon Withdraw: **448 B proof**, **6,217** (`0.62%` of 1M) |
| **`AnonymousAgentVoucher`** | Unlinkable API / machine-payment voucher pool for AI agents. Redeems fixed-unit credits anonymously to any service provider while enforcing an on-chain 32-byte `OUTPUTS(1).R4 = serviceRequestHash` receipt and bounded Babel/relayer fee. | **599 B** | 1-of-4 Gasless API Redeem: **224 B proof**, **3,355** (`0.34%` of 1M) |

> **Reference Node Parity:** Both contracts are verified **2/2 byte-for-byte identical** against the official Ergo v6 reference node (`ergo-6.0.3.jar` `/script/p2sAddress` `treeVersion = 3` and `/script/addressToTree`).

---

## Live On-Chain Ergo Testnet Proofs (Mined & Confirmed in Block `#670,421`!)

Not just local simulations — a real **8-member `RingNotePool` (`574 B` ErgoTree, Singleton NFT `dc72d9555fa2eaf52748b6adf0d5d40e4ea1823362e3c0c56513cb93b897068c`)** was deployed, funded, and anonymously withdrawn on the live Ergo Testnet blockchain (verified on active Testnet tip `ergo-6.1.3` Block `#670,421`), AND a live **Double-Spend Attack** with the same Key Image was rejected directly by the Testnet node!

| Step | Action | Mined Block | Sigma v6 Cost | Proof Size | Ergo Testnet TxId |
| :--- | :--- | :---: | ---: | ---: | :--- |
| **ECASH-1** | Mint Singleton Pool NFT & Seed 7 Keys (`0.72 tERG`) | `#670,421` | `403` (`0.04%`) | `56 B` | [`b3951227…bffcacc`](https://testnet.ergoplatform.com/en/transactions/b3951227e2646cc3cb7976f7fae86629116ea9b6b760ecad543fe5a27bffcacc) |
| **ECASH-2** | Deposit `#8` (`mode=0L`, completes 8-member ring) | `#670,421` | `497` (`0.05%`) | **`0 B`** (pool in) | [`28da3937…fb85e31`](https://testnet.ergoplatform.com/en/transactions/28da39374192fe6be00743bd3250fc3f288ae006d1079f7e556e1834efb85e31) |
| **ECASH-3** | **1-of-8 Gasless Anon Ring Withdraw (`mode=1L`, 0 SNARKs!)** | `#670,421` | **`6,217` (`0.62%`)** | **`448 B`** (`proveDHTuple` + `InsertOnly AVL+`) | [`999156e1…060cd1a6`](https://testnet.ergoplatform.com/en/transactions/999156e140b20b744254fa02ecb7e4c8d09f02fa0b7b42c6dddd0bf7060cd1a6) |
| **ECASH-NEG** | **Live Double-Spend Attack (Same Key Image)** | Rejected | Blocked | **`HTTP 400`** | Live `ergo-6.1.3` node rejected (`Scripts of all transaction inputs should pass verification`) |

---

## Live Interactive Privacy Visualizer & 100% Pure-JS Browser Ring Prover

Explore **[Live Testnet Ring Mini-App & Privacy Visualizer](https://a-shannon.github.io/ergo-private-ecash/)**:
- **Zero-Dependency Pure-JS Browser 1-of-N Ring Prover ([`docs/ergo-ring-prover.js`](docs/ergo-ring-prover.js) + [`docs/ergo-avl-prover.js`](docs/ergo-avl-prover.js)):** implements `secp256k1`, deterministic NUMS `deriveNumsGenerator`, `InsertOnly (0x01)` `BatchAVLProver`, `UnsignedErgoLikeTransaction.bytesToSign`, and native Ergo `COR(proveDHTuple)` Fiat-Shamir proofs (`448 B` for 1-of-8) completely in pure JavaScript — **verified `TRUE` directly inside Ergo's real Scala `SigmaPropVerifier 6.0.3` in CI (`JsRingProverParitySpec`)!**
- **Live Testnet Deposit & Gasless Anon Withdraw:** inspect the live Block `#670,421` `RingNotePool`, deposit a fresh ephemeral note via **Nautilus EIP-12** (`0 B` pool proof), or sign & broadcast a **gasless 1-of-N anonymous withdrawal** right in your browser (zero Nautilus prompt on withdrawal, zero personal fee-UTXO linkage!).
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
