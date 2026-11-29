/**
 * Ergo Private eCash — Zero-Dependency Pure-JS Browser & Node.js 1-of-N Linkable Ring Signature Prover!
 *
 * Implements Ergo's native Sigma protocol `atLeast(1, ringPks.map(pk => proveDHTuple(G, H, pk, I)))`
 * completely in pure JavaScript (zero WASM, zero backend, zero SNARKs, zero Nautilus prompt on withdrawal!):
 *   - Pure-JS `secp256k1` elliptic curve arithmetic & deterministic NUMS `deriveNumsGenerator(domainTag)`
 *   - Exact `GF(2^192)` finite field arithmetic (x^192 + x^7 + x^2 + x + 1) & polynomial interpolation
 *   - Exact Ergo `FiatShamirTree.toBytes(CTHRESHOLD(1, proveDHTuple))` & `SigSerializer.toProofBytes` (`448 B` for 1-of-8!)
 *   - Exact `UnsignedErgoLikeTransaction.bytesToSign` serializer
 *   - Exact `InsertOnly (0x01) BatchAVLProver` nullifier proofs via `./ergo-avl-prover.js`
 *   - 1-click Nautilus EIP-12 Deposit (`0 B` pool proof) & Mint Pool builders
 *
 * Verified 100% bit-for-bit against official Scala `sigma-state 6.0.3` (`SigmaPropVerifier`) in CI!
 * MIT License — Copyright (c) 2026 A. Shannon
 */
(function (root) {
  "use strict";

  const SENTINEL_NFT_HEX = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
  // Hardened v2 RingNotePool ErgoTree (753 B, 8-Gate audited, exact Sigma v6 parity with PrivateEcashContracts.scala)
  const RING_POOL_TEMPLATE_HEX = "1bee052706010004000402040404060400040204000e20aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa040005020400020104400400040204080500058080d0d88bdea2e30205000500058080d0d88bdea2e30204020501050004200502050204020404050002010402050201000100010004020100d810d601db6308a7d602e4c6a70564d603e4c6a70707d604db6a01ddd6059f72047300d606e4c6a70611d607b27206730100d608b27206730200d609e4c6a70413d60ab27206730300d60bb27206730400d60cb2a5730500d60dedededededededededededededed93b172017306938cb27201730700017308938cb2720173090002730a93c5b2a4730b00c5a7eded93db64027202730c93db64037202730d93e5db64047202730e730fed94720372059472037204edededededededed93b1720673109172077311907207731292720873138f7208720793720a7eb172090592720b731490720b720a90c1a7731592b1a5731693c2720cc2a793db6308720c7201e6c6720c0413e6c6720c0564e6c6720c0611e6c6720c070793e4c6720c07077203d60ee5e300057317d60fe30107d610e5720f7205eb02d1ededededededededed720d93720e7318e6720f8fb1720973199472107205efae7209d9011107937211721092c1720c9ac1a7720793e4c6720c0413b37209830107721093e4c6720c0564720293e4c6720c0611830405720772089a720a731a720b9595edededededed720d93720e731be6720f92b17209731c8f720b720a91c1a7720792b1a5731dd802d611e3020ed612e3030595ede67211e67212d801d613e4721295eded9472107205927213731e9072137208d801d614dc640c72020283013c0e0e8602cbdb07027210830102731fe47211ededededede6721492c1720c99c1a7720792c1b2a5732000997207721393e4c6720c0413720993e4c6720c0564e4721493e4c6720c061183040572077208720a9a720b7321732273237324987325ad7209d9011107ce7204720372117210d17326";
  // Historical live Block #670,421 Testnet v1 template (574 B) kept for reference parity
  const LIVE_TESTNET_V1_TEMPLATE_HEX = "1bbb041d0400060100040004000e20aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa040005020408040205010400040404020406050005000420050205020402040405000201040205020100010004020100d810d601db6308a7d602e4c6a70611d603b2a5730000d604db6a01ddd6059f72047301d606e4c6a70707d607edededededededededed91b172017302938cb27201730300017304938cb2720173050002730693b17202730792b1a5730893c27203c2a793db630872037201e6c672030413e6c672030564e6c67203061193e5c67203070772057206d608e5e300057309d609e4c6a70413d60ae5e301077205d60bb27202730a00d60ce4c6a70564d60db27202730b00d60eb27202730c00d60fb27202730d00d610e5e30305730eeb02d1edededededededed7207937208730f8fb17209731094720a7205efae7209d9011107937211720a92c172039ac1a7720b93e4c672030413b37209830107720a93e4c672030564720c93e4c672030611830405720b720e9a720d7311720f9595edededed7207937208731292b1720973138f720f720d92b1a5731495eded94720a72059272107315907210720ed801d611dc640c720c0283013c0e0e8602cbdb0702720a8301027316e5e3020e830002ededededede6721192c1720399c1a7720b92c1b2a573170099720b721093e4c672030413720993e4c672030564e4721193e4c672030611830405720b720e720d9a720f73187319731a98731bad7209d9011107ce720472067211720ad1731c";
  const MINER_FEE_TREE = "1005040004000e36100204a00b08cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ea02d192a39a8cc7a701730073011001020402d19683030193a38cc7b2a57300000193c2b2a57301007473027303830108cdeeac93b1a57304";

  // --- secp256k1 constants ---
  const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
  const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
  const G = {
    x: 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
    y: 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n
  };

  function getAvl() {
    if (typeof module !== "undefined" && module.exports) return require("./ergo-avl-prover.js");
    return root.ErgoAvlProver;
  }

  function fromHex(h) {
    const c = h.trim().toLowerCase().replace(/^0x/, "");
    const out = new Uint8Array(c.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(c.slice(i * 2, i * 2 + 2), 16);
    return out;
  }

  function toHex(u8) {
    let s = "";
    for (let i = 0; i < u8.length; i++) s += u8[i].toString(16).padStart(2, "0");
    return s;
  }

  function concatBytes(...arrs) {
    let total = 0;
    for (const a of arrs) total += a.length;
    const out = new Uint8Array(total);
    let off = 0;
    for (const a of arrs) { out.set(a, off); off += a.length; }
    return out;
  }

  function bigIntToBytesBE(v, len) {
    let x = BigInt(v);
    const out = new Uint8Array(len);
    for (let i = len - 1; i >= 0; i--) { out[i] = Number(x & 0xffn); x >>= 8n; }
    return out;
  }

  function bytesBEToBigInt(u8) {
    let x = 0n;
    for (let i = 0; i < u8.length; i++) x = (x << 8n) | BigInt(u8[i]);
    return x;
  }

  function randomBytes(len) {
    const out = new Uint8Array(len);
    if (typeof crypto !== "undefined" && crypto.getRandomValues) {
      crypto.getRandomValues(out);
    } else {
      const nodeCrypto = require("crypto");
      out.set(nodeCrypto.randomBytes(len));
    }
    return out;
  }

  function mod(a, m) { const r = a % m; return r >= 0n ? r : r + m; }

  function modPow(base, exp, m) {
    let res = 1n, b = mod(base, m), e = exp;
    while (e > 0n) {
      if (e & 1n) res = (res * b) % m;
      b = (b * b) % m;
      e >>= 1n;
    }
    return res;
  }

  function modInv(a, m) { return modPow(a, m - 2n, m); }

  function pointNeg(pt) { return pt === null ? null : { x: pt.x, y: mod(P - pt.y, P) }; }

  function pointAdd(p1, p2) {
    if (p1 === null) return p2;
    if (p2 === null) return p1;
    if (p1.x === p2.x) {
      if (mod(p1.y + p2.y, P) === 0n) return null;
      const lam = mod(3n * p1.x * p1.x * modInv(2n * p1.y, P), P);
      const x3 = mod(lam * lam - 2n * p1.x, P);
      const y3 = mod(lam * (p1.x - x3) - p1.y, P);
      return { x: x3, y: y3 };
    }
    const lam = mod((p2.y - p1.y) * modInv(mod(p2.x - p1.x, P), P), P);
    const x3 = mod(lam * lam - p1.x - p2.x, P);
    const y3 = mod(lam * (p1.x - x3) - p1.y, P);
    return { x: x3, y: y3 };
  }

  function pointMul(pt, k) {
    let s = mod(BigInt(k), N);
    let res = null;
    let cur = pt;
    while (s > 0n) {
      if (s & 1n) res = pointAdd(res, cur);
      cur = pointAdd(cur, cur);
      s >>= 1n;
    }
    return res;
  }

  function compressPoint(pt) {
    if (pt === null) return new Uint8Array(33); // identity
    const out = new Uint8Array(33);
    out[0] = (pt.y & 1n) === 0n ? 0x02 : 0x03;
    out.set(bigIntToBytesBE(pt.x, 32), 1);
    return out;
  }

  function decompressPoint(u8) {
    if (u8.length !== 33) throw new Error("Compressed point must be 33 bytes");
    const prefix = u8[0];
    if (prefix === 0x00) return null;
    if (prefix !== 0x02 && prefix !== 0x03) throw new Error("Invalid point prefix: " + prefix);
    const x = bytesBEToBigInt(u8.subarray(1, 33));
    if (x >= P) return undefined;
    const rhs = mod(modPow(x, 3n, P) + 7n, P);
    const y = modPow(rhs, (P + 1n) >> 2n, P);
    if (mod(y * y, P) !== rhs) return undefined;
    const wantOdd = prefix === 0x03;
    const finalY = ((y & 1n) === 1n) === wantOdd ? y : P - y;
    return { x, y: finalY };
  }

  function deriveNumsGenerator(domainTag) {
    const { blake2b256 } = getAvl();
    const tagBytes = new TextEncoder().encode(domainTag);
    for (let c = 0; c < 10000; c++) {
      const be32 = new Uint8Array([(c >>> 24) & 0xff, (c >>> 16) & 0xff, (c >>> 8) & 0xff, c & 0xff]);
      const xBytes = blake2b256(concatBytes(tagBytes, be32));
      const comp = concatBytes(new Uint8Array([0x02]), xBytes);
      const pt = decompressPoint(comp);
      if (pt && !(pt.x === G.x && pt.y === G.y)) return pt;
    }
    throw new Error("Failed to derive NUMS generator");
  }

  // --- Exact GF(2^192) Finite Field (mod x^192 + x^7 + x^2 + x + 1, little-endian 24 bytes!) ---
  const GF_IRRED = (1n << 192n) | 0x87n;
  const GF_BIT192 = 1n << 192n;

  function gfFromBytes(u8) {
    if (u8.length !== 24) throw new Error("GF2_192 element must be 24 bytes");
    let x = 0n;
    for (let i = 23; i >= 0; i--) x = (x << 8n) | BigInt(u8[i]);
    return x;
  }

  function gfToBytes(v) {
    let x = v;
    const out = new Uint8Array(24);
    for (let i = 0; i < 24; i++) { out[i] = Number(x & 0xffn); x >>= 8n; }
    return out;
  }

  function gfAdd(a, b) { return a ^ b; }

  function gfMul(a, b) {
    let res = 0n, x = a, y = b;
    while (y > 0n) {
      if (y & 1n) res ^= x;
      x <<= 1n;
      if (x & GF_BIT192) x ^= GF_IRRED;
      y >>= 1n;
    }
    return res;
  }

  function gfInv(a) {
    if (a === 0n) throw new Error("GF2_192 division by zero");
    // a^(2^192 - 2) = product_{k=1..191} a^(2^k)
    let res = 1n;
    let sq = a;
    for (let k = 1; k < 192; k++) {
      sq = gfMul(sq, sq);
      res = gfMul(res, sq);
    }
    return res;
  }

  function gfPolyEval(coeffs, xByte) {
    const x = BigInt(xByte & 0xff);
    let res = coeffs[coeffs.length - 1];
    for (let d = coeffs.length - 2; d >= 0; d--) {
      res = gfAdd(gfMul(res, x), coeffs[d]);
    }
    return res;
  }

  /**
   * Exact port of `GF2_192_Poly.interpolate(points, values, valueAt0)`:
   * Returns polynomial coefficients `[c_0, c_1, ..., c_m]` where `c_0 == valueAt0`
   * and `eval(points[i]) == values[i]`.
   */
  function gfPolyInterpolate(points, values, valueAt0) {
    const m = points.length; // degree = m
    // Build Newton basis iteratively starting with Q(x) = valueAt0, P(x) = x
    const q = new Array(m + 1).fill(0n);
    q[0] = valueAt0;
    let qDeg = 0;

    // p(x) = x initially (monic degree 1: [0, 1])
    const p = new Array(m + 1).fill(0n);
    p[0] = 0n;
    p[1] = 1n;
    let pDeg = 1;

    for (let i = 0; i < m; i++) {
      const xi = BigInt(points[i] & 0xff);
      // Evaluate current q(xi) and p(xi)
      let qVal = q[qDeg];
      for (let d = qDeg - 1; d >= 0; d--) qVal = gfAdd(gfMul(qVal, xi), q[d]);
      let pVal = p[pDeg];
      for (let d = pDeg - 1; d >= 0; d--) pVal = gfAdd(gfMul(pVal, xi), p[d]);

      const r = gfMul(gfAdd(values[i], qVal), gfInv(pVal));
      // q = q + r * p
      for (let j = 0; j < pDeg; j++) q[j] = gfAdd(q[j], gfMul(p[j], r));
      q[pDeg] = r;
      qDeg = pDeg;

      if (i + 1 < m) {
        // p = p * (x + xi)
        p[pDeg + 1] = 1n;
        for (let j = pDeg; j > 0; j--) p[j] = gfAdd(gfMul(p[j], xi), p[j - 1]);
        p[0] = gfMul(p[0], xi);
        pDeg += 1;
      }
    }
    return q;
  }

  // --- Sigma VLQ / ZigZag / Transaction `bytesToSign` Serializer ---
  function putVlq(val) {
    let x = BigInt(val);
    const out = [];
    while (true) {
      if ((x & ~0x7fn) === 0n) { out.push(Number(x)); break; }
      out.push(Number((x & 0x7fn) | 0x80n));
      x >>= 7n;
    }
    return new Uint8Array(out);
  }

  function zigzag64(n) {
    const x = BigInt.asIntN(64, BigInt(n));
    return BigInt.asUintN(64, (x << 1n) ^ (x >> 63n));
  }

  function encLong(v) { return toHex(concatBytes(new Uint8Array([0x05]), putVlq(zigzag64(v)))); }
  function encLongArr(arr) { return toHex(concatBytes(new Uint8Array([0x11]), putVlq(arr.length), ...arr.map(v => putVlq(zigzag64(v))))); }
  function encByteArr(u8) { return toHex(concatBytes(new Uint8Array([0x0e]), putVlq(u8.length), u8)); }
  function encGE(pt33) { return toHex(concatBytes(new Uint8Array([0x07]), pt33)); }
  function encGEArr(pts33) { return toHex(concatBytes(new Uint8Array([0x13]), putVlq(pts33.length), ...pts33)); }

  function u16BE(n) { return new Uint8Array([(n >> 8) & 0xff, n & 0xff]); }

  /**
   * Exact canonical `UnsignedErgoLikeTransaction.bytesToSign` matching Ergo consensus (`sigma-state 6.0.3`).
   */
  function serializeUnsignedTxBytesToSign(utx) {
    const parts = [];
    // 1. Inputs
    parts.push(putVlq(utx.inputs.length));
    for (const inp of utx.inputs) {
      parts.push(fromHex(inp.boxId));
      parts.push(new Uint8Array([0x00])); // empty spendingProof length = 0
      const ext = inp.extension || {};
      const keys = Object.keys(ext).map(k => parseInt(k, 10)).sort((a, b) => a - b);
      parts.push(putVlq(keys.length));
      for (const k of keys) {
        parts.push(new Uint8Array([k & 0xff]));
        parts.push(fromHex(ext[String(k)]));
      }
    }
    // 2. Data inputs
    const dIns = utx.dataInputs || [];
    parts.push(putVlq(dIns.length));
    for (const d of dIns) parts.push(fromHex(d.boxId));
    // 3. Distinct token IDs across outputs in order of first appearance
    const distinctTokens = [];
    const tokenIdx = new Map();
    for (const o of utx.outputs) {
      for (const a of (o.assets || [])) {
        const tid = a.tokenId.toLowerCase();
        if (!tokenIdx.has(tid)) {
          tokenIdx.set(tid, distinctTokens.length);
          distinctTokens.push(tid);
        }
      }
    }
    parts.push(putVlq(distinctTokens.length));
    for (const tid of distinctTokens) parts.push(fromHex(tid));
    // 4. Outputs
    parts.push(putVlq(utx.outputs.length));
    for (const o of utx.outputs) {
      parts.push(putVlq(BigInt(o.value)));
      parts.push(fromHex(o.ergoTree));
      parts.push(putVlq(o.creationHeight));
      const assets = o.assets || [];
      parts.push(putVlq(assets.length));
      for (const a of assets) {
        parts.push(putVlq(tokenIdx.get(a.tokenId.toLowerCase())));
        parts.push(putVlq(BigInt(a.amount)));
      }
      const regs = o.additionalRegisters || {};
      const rKeys = Object.keys(regs).sort(); // R4, R5, ...
      parts.push(putVlq(rKeys.length));
      for (const rk of rKeys) parts.push(fromHex(regs[rk]));
    }
    return concatBytes(...parts);
  }

  /**
   * Generate an exact Ergo Sigma `atLeast(1, [ProveDHTuple(G, H, pk_i, I)])` proof!
   * In Ergo Sigma v6, `atLeast(1, children)` reduces to `COR(children)` (or single `ProveDHTuple` when n == 1):
   *   - n == 1: `e_0 (24 B) || z_0 (32 B)` = 56 B
   *   - n >= 2: `rootChallenge (24 B) || [e_0(24B)||z_0(32B)]..[e_{n-2}(24B)||z_{n-2}(32B)] || z_{n-1}(32B)` = 448 B for 1-of-8!
   */
  function proveLinkableRing(ringPksHex, poolHHex, secretBigInt, realIdx, messageToSign) {
    const { blake2b256 } = getAvl();
    const n = ringPksHex.length;
    if (n < 1) throw new Error("Ring size must be >= 1");
    if (realIdx < 0 || realIdx >= n) throw new Error("realIdx out of bounds");

    const x = mod(BigInt(secretBigInt), N);
    const poolH = decompressPoint(fromHex(poolHHex));
    const G33 = compressPoint(G);
    const H33 = compressPoint(poolH);
    const kiPt = pointMul(poolH, x);
    const ki33 = compressPoint(kiPt);

    const ringPts = ringPksHex.map(h => decompressPoint(fromHex(h)));
    const expectedPk = pointMul(G, x);
    if (toHex(compressPoint(expectedPk)) !== ringPksHex[realIdx].toLowerCase()) {
      throw new Error("Secret scalar does not match ringPks[realIdx]");
    }

    // Step 1: Real commitment + Simulated commitments/challenges/responses for all decoys
    let rReal = 0n;
    while (rReal === 0n) rReal = mod(bytesBEToBigInt(randomBytes(32)), N);
    const aReal = pointMul(G, rReal);
    const bReal = pointMul(poolH, rReal);

    const commitsA = new Array(n);
    const commitsB = new Array(n);
    const challenges = new Array(n).fill(null);
    const responsesZ = new Array(n).fill(null);

    for (let i = 0; i < n; i++) {
      if (i === realIdx) {
        commitsA[i] = aReal;
        commitsB[i] = bReal;
      } else {
        const eBytes = randomBytes(24);
        let zSim = 0n;
        while (zSim === 0n) zSim = mod(bytesBEToBigInt(randomBytes(32)), N);
        const eBig = bytesBEToBigInt(eBytes);
        const minusE = mod(N - mod(eBig, N), N);
        commitsA[i] = pointAdd(pointMul(G, zSim), pointMul(ringPts[i], minusE));
        commitsB[i] = pointAdd(pointMul(poolH, zSim), pointMul(kiPt, minusE));
        challenges[i] = eBytes;
        responsesZ[i] = zSim;
      }
    }

    // Step 2: FiatShamirTree.toBytes (COR for n >= 2: 0x00 || 0x01(OrConjecture) || u16BE(n) || leaves; single leaf for n == 1)
    const fsParts = n >= 2 ? [new Uint8Array([0x00, 0x01]), u16BE(n)] : [];
    const dhtPrefix = new Uint8Array([0x10, 0x01, 0x08, 0xce]);
    const dhtSuffix = new Uint8Array([0x73, 0x00]);
    for (let i = 0; i < n; i++) {
      const pk33 = fromHex(ringPksHex[i]);
      const propBytes = concatBytes(dhtPrefix, G33, H33, pk33, ki33, dhtSuffix); // exact 138 bytes
      const commitBytes = concatBytes(compressPoint(commitsA[i]), compressPoint(commitsB[i])); // exact 66 bytes
      fsParts.push(new Uint8Array([0x01]), u16BE(propBytes.length), propBytes, u16BE(commitBytes.length), commitBytes);
    }
    const fsBytes = concatBytes(...fsParts);

    // Step 3: Strong Fiat-Shamir root challenge = blake2b256(fsBytes || messageToSign)[0..24)
    const rootChallengeBytes = blake2b256(concatBytes(fsBytes, messageToSign)).subarray(0, 24);

    // Step 4: Real challenge = rootChallenge XOR (all simulated challenges)
    const eRealBytes = new Uint8Array(rootChallengeBytes);
    for (let i = 0; i < n; i++) {
      if (i !== realIdx) {
        for (let b = 0; b < 24; b++) eRealBytes[b] ^= challenges[i][b];
      }
    }
    challenges[realIdx] = eRealBytes;

    // Step 5: Real response z_real = (r + e_real * x) mod N
    const eRealBig = bytesBEToBigInt(eRealBytes);
    responsesZ[realIdx] = mod(rReal + mod(eRealBig * x, N), N);

    // Step 6: SigSerializer.toProofBytes
    const proofParts = [];
    if (n === 1) {
      proofParts.push(eRealBytes, bigIntToBytesBE(responsesZ[0], 32));
    } else {
      proofParts.push(rootChallengeBytes);
      for (let i = 0; i < n - 1; i++) {
        proofParts.push(challenges[i], bigIntToBytesBE(responsesZ[i], 32));
      }
      proofParts.push(bigIntToBytesBE(responsesZ[n - 1], 32));
    }
    const proofBytes = concatBytes(...proofParts);
    return {
      keyImageHex: toHex(ki33),
      proofBytes,
      proofHex: toHex(proofBytes)
    };
  }

  function poolErgoTreeHex(poolNftHex) {
    const clean = poolNftHex.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(clean)) throw new Error("poolNftHex must be 64 hex chars");
    return RING_POOL_TEMPLATE_HEX.replace(SENTINEL_NFT_HEX, clean);
  }

  /**
   * Build & sign a COMPLETE Gasless 1-of-N Anonymous Ring Withdrawal transaction 100% in Pure JS!
   * Zero Nautilus prompt required — ready for direct Ergo Node v6 `POST /transactions`!
   */
  function buildAndSignGaslessRingWithdrawTx(params) {
    const { BatchAVLProver, encodeAvlTreeConstant, blake2b256 } = getAvl();
    const {
      poolBox,            // { boxId, value, ergoTree, assets, additionalRegisters }
      poolNftHex,
      ringPksHex,         // Array<66-hex compressed secp256k1 points>
      spentKeyImagesHex,  // Array<66-hex previously spent keyImages in chronological order>
      poolHHex,           // 66-hex NUMS generator H
      denominationNano,   // BigInt
      maxRelayerFeeNano,  // BigInt
      totalDeposits,      // BigInt
      totalWithdrawals,   // BigInt
      secretBigInt,       // Spender's private scalar x
      realIdx,            // Index of x*G in ringPksHex
      recipientErgoTreeHex,
      relayerFeeNano,     // BigInt (e.g. 2_000_000n = 0.002 ERG)
      creationHeight
    } = params;

    const x = mod(BigInt(secretBigInt), N);
    const poolH = decompressPoint(fromHex(poolHHex));
    const ki33 = compressPoint(pointMul(poolH, x));
    const nfKey = blake2b256(ki33);

    // Reconstruct exact InsertOnly (0x01) AVL+ nullifier set & prove insertion of blake2b256(ki)
    const avl = new BatchAVLProver(32, 1, blake2b256);
    for (const prevKiHex of (spentKeyImagesHex || [])) {
      avl.insert(blake2b256(fromHex(prevKiHex)), new Uint8Array([0x01]));
      avl.generateProof();
    }
    avl.insert(nfKey, new Uint8Array([0x01]));
    const avlProof = avl.generateProof();
    const nextAvlConstHex = toHex(encodeAvlTreeConstant(avl.digest(), 0x01, 32, 1));

    const denom = BigInt(denominationNano);
    const fee = BigInt(relayerFeeNano);
    const nextPoolVal = BigInt(poolBox.value) - denom;
    const payoutVal = denom - fee;
    if (nextPoolVal < 1_000_000n) throw new Error("Pool carrier ERG below min box value");
    if (payoutVal < 1_000_000n) throw new Error("Payout below min box value");

    const extension = {
      "0": encLong(1n),
      "1": encGE(ki33),
      "2": encByteArr(avlProof),
      "3": encLong(fee)
    };

    const outputs = [
      {
        value: nextPoolVal.toString(),
        ergoTree: poolBox.ergoTree || poolErgoTreeHex(poolNftHex),
        creationHeight,
        assets: [{ tokenId: poolNftHex, amount: "1" }],
        additionalRegisters: {
          R4: encGEArr(ringPksHex.map(fromHex)),
          R5: nextAvlConstHex,
          R6: encLongArr([denom, BigInt(maxRelayerFeeNano), BigInt(totalDeposits), BigInt(totalWithdrawals) + 1n]),
          R7: encGE(fromHex(poolHHex))
        }
      },
      {
        value: payoutVal.toString(),
        ergoTree: recipientErgoTreeHex,
        creationHeight,
        assets: [],
        additionalRegisters: {}
      },
      {
        value: fee.toString(),
        ergoTree: MINER_FEE_TREE,
        creationHeight,
        assets: [],
        additionalRegisters: {}
      }
    ];

    const unsignedTx = {
      inputs: [{ boxId: poolBox.boxId, extension }],
      dataInputs: [],
      outputs
    };
    const msgToSign = serializeUnsignedTxBytesToSign(unsignedTx);
    const sig = proveLinkableRing(ringPksHex, poolHHex, x, realIdx, msgToSign);

    return {
      keyImageHex: sig.keyImageHex,
      nullifierKeyHex: toHex(nfKey),
      avlProofBytes: avlProof.length,
      proofBytesLength: sig.proofBytes.length,
      messageToSignHex: toHex(msgToSign),
      signedTx: {
        inputs: [
          {
            boxId: poolBox.boxId,
            spendingProof: {
              proofBytes: sig.proofHex,
              extension
            }
          }
        ],
        dataInputs: [],
        outputs: outputs.map(o => ({
          value: Number(o.value),
          ergoTree: o.ergoTree,
          creationHeight: o.creationHeight,
          assets: o.assets.map(a => ({ tokenId: a.tokenId, amount: Number(a.amount) })),
          additionalRegisters: o.additionalRegisters
        }))
      }
    };
  }

  /**
   * Build Nautilus EIP-12 Deposit Tx (`mode = 0L`, 0 B pool proof!) into an active live RingNotePool box.
   */
  function buildNautilusDepositEip12(params) {
    const {
      poolBox,
      poolNftHex,
      ringPksHex,
      poolAvlR5Hex,
      poolHHex,
      denominationNano,
      maxRelayerFeeNano,
      totalDeposits,
      totalWithdrawals,
      newPubKeyHex,
      wallet,
      creationHeight,
      kit
    } = params;
    const denom = BigInt(denominationNano);
    const feeNano = 1_100_000n;
    const need = denom + feeNano + 1_000_000n;

    const userInputs = [];
    let sum = 0n;
    const toks = new Map();
    for (const u of wallet.utxos) {
      userInputs.push(kit.normalizeBoxForEip12(u));
      sum += BigInt(u.value);
      for (const a of (u.assets || [])) toks.set(a.tokenId, (toks.get(a.tokenId) || 0n) + BigInt(a.amount));
      if (sum >= need) break;
    }
    if (sum < need) throw new Error("Insufficient Testnet ERG in Nautilus for pool deposit + fee");

    const nextRing = [...ringPksHex, newPubKeyHex.toLowerCase()];
    const poolExt = {
      "0": encLong(0n),
      "1": encGE(fromHex(newPubKeyHex))
    };
    const changeVal = sum - denom - feeNano;
    const changeAssets = [...toks.entries()].map(([tokenId, amount]) => ({ tokenId, amount: amount.toString() }));

    return {
      inputs: [
        kit.normalizeBoxForEip12(poolBox, poolExt),
        ...userInputs
      ],
      dataInputs: [],
      outputs: [
        {
          value: (BigInt(poolBox.value) + denom).toString(),
          ergoTree: poolBox.ergoTree || poolErgoTreeHex(poolNftHex),
          assets: [{ tokenId: poolNftHex, amount: "1" }],
          additionalRegisters: {
            R4: encGEArr(nextRing.map(fromHex)),
            R5: poolAvlR5Hex,
            R6: encLongArr([denom, BigInt(maxRelayerFeeNano), BigInt(totalDeposits) + 1n, BigInt(totalWithdrawals)]),
            R7: encGE(fromHex(poolHHex))
          },
          creationHeight
        },
        {
          value: changeVal.toString(),
          ergoTree: wallet.ergoTreeHex,
          assets: changeAssets,
          additionalRegisters: {},
          creationHeight
        },
        {
          value: feeNano.toString(),
          ergoTree: MINER_FEE_TREE,
          assets: [],
          additionalRegisters: {},
          creationHeight
        }
      ]
    };
  }

  function generateFreshNoteKey() {
    let x = 0n;
    while (x === 0n) x = mod(bytesBEToBigInt(randomBytes(32)), N);
    const pkHex = toHex(compressPoint(pointMul(G, x)));
    return { secretHex: toHex(bigIntToBytesBE(x, 32)), secretBigInt: x, pubKeyHex: pkHex };
  }

  const api = {
    SENTINEL_NFT_HEX,
    RING_POOL_TEMPLATE_HEX,
    LIVE_TESTNET_V1_TEMPLATE_HEX,
    G, N, P,
    poolErgoTreeHex,
    pointMul, pointAdd, compressPoint, decompressPoint,
    deriveNumsGenerator,
    generateFreshNoteKey,
    serializeUnsignedTxBytesToSign,
    proveLinkableRing,
    buildAndSignGaslessRingWithdrawTx,
    buildNautilusDepositEip12,
    toHex, fromHex
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else {
    root.ErgoRingProver = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : window);
