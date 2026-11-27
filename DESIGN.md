# Cryptographic & Protocol Design — `ergo-private-ecash`

## 1. Nothing-Up-My-Sleeve (NUMS) Secondary Generator `H`

Linkable Ring Signatures require a second prime-order generator `H ∈ secp256k1` whose discrete logarithm `log_G(H)` is **unknown to every party** (including the pool creator). If anyone knew `k` with `H = k·G`, they could compute `I_i = k·P_i` for every depositor's public key `P_i` and deanonymize every withdrawal!

`RingCrypto.deriveNumsGenerator(domainTag)` uses deterministic try-and-increment hash-to-curve with Ergo's exact consensus compressed-point parser:
```text
counter = 0, 1, 2, ...
candidate = 0x02 || Blake2b256(domainTag || be32(counter))
H = first valid secp256k1 point != identity && != G
```
For `"ERGO_RING_NOTE_POOL_10ERG_V1"`, this yields:
```text
H = 025f86f386aad3cf8f52e735749005f67fd475aa144a493f530e211e991a664c4f
```
Anyone can independently re-run `deriveNumsGenerator` to verify zero trapdoor exists.

---

## 2. Linkable Ring Proof Soundness & Anonymity

Given a ring `R = (P_0, ..., P_{n-1})` in `R4` and a candidate key image `I = getVar[GroupElement](1)`:
```scala
atLeast(1, ringPks.map({ (pk: GroupElement) =>
  proveDHTuple(groupGenerator, poolH, pk, keyImage)
}))
```
1. **Zero-Knowledge Witness Hiding:** Ergo's `SigmaPropProver` executes a real Chaum-Pedersen 3-move transcript for the single index `i` where the spender holds `DiffieHellmanTupleProverInput(x_i, ProveDHTuple(G, H, P_i, I))` and runs the HVZK simulator on the remaining `n - 1` branches with Shamir secret-shared Fiat-Shamir challenges. Every verified proof is `56 * n` bytes (`224 B` for `n = 4`, `448 B` for `n = 8`).
2. **Binding to Recipient & Fee:** Because Ergo's Fiat-Shamir challenge hashes the entire transaction `messageToSign` (inputs, outputs, recipient script, relayer fee, and successor AVL+ digest), no miner or relayer can redirect `OUTPUTS(1)` after the anonymous spender signs!
3. **Uniqueness of Key Image:** Because `secp256k1` has prime order `q` and `H != identity`, for any `P_i = x_i·G`, there is a **unique** point `I = x_i·H` satisfying `log_G(P_i) == log_H(I)`. Thus depositor `i` cannot invent a second key image `I'` to evade the `AvlTree InsertOnly (0x01)` nullifier check.
4. **Point-at-Infinity Guard:** Both contracts reject `ptVar == groupGenerator.exp(0.toBigInt)` on deposit and withdrawal so no trivial `0·G = 0·H` identity-point forgery can ever enter `R4` or `keyImage`.

---

## 3. Gasless AI Agent Voucher Settlement (`AnonymousAgentVoucher`)

In `AnonymousAgentVoucherScript`, `OUTPUTS(1)` must satisfy:
```scala
apiPay.R4[Coll[Byte]].getOrElse(Coll[Byte]()).size == 32 &&
apiPay.value >= unit - babelFee
```
This lets an autonomous AI agent pay an HTTP 402 / API invoice hash (`R4 = blake2b256(invoiceId)`) completely unlinkably from its funding wallet, while letting an independent relayer or Babel-fee box collect `<= maxBabelFee` to cover Ergo's L1 transaction fee—eliminating fee-UTXO identity leaks.
