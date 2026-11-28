/**
 * Zero-Dependency Pure-JS Ergo BatchAVL+ Prover (Scorex / Ergo Sigma v6 Consensus Format).
 *
 * Exact port of `scorex.crypto.authds.avltree.batch.BatchAVLProver` (eprint.iacr.org/2016/994):
 *   - Supports Lookup, Insert, Update (fixed or variable valueLengthOpt)
 *   - Produces bit-exact 33-byte root digests (32B Blake2b256 root label || 1B tree height)
 *   - Produces bit-exact serialized batch proofs verified natively by Ergo `AvlTree.insert/update/get`
 *   - Encodes Sigma `SAvlTree` register constants (`0x64 || digest33 || flags || VLQ(keyLen) || valLenOpt`)
 *
 * Verified bit-for-bit against official Scala `sigma-state 6.0.3` (`BatchAVLProver` & `SigmaPropVerifier`).
 * MIT License — Copyright (c) 2026 A. Shannon
 */
(function (root) {
  "use strict";

  const LEAF_PACK = 2;
  const LABEL_PACK = 3;
  const END_PACK = 4;

  // Built-in RFC 7693 Blake2b-256 (verified bit-for-bit against Scorex Blake2b256)
  const B2B_IV = new BigUint64Array([
    0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
    0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n
  ]);
  const B2B_SIGMA = [
    [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15],[14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3],
    [11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4],[7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8],
    [9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13],[2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9],
    [12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11],[13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10],
    [6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5],[10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0],
    [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15],[14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3]
  ];
  const MASK64 = 0xffffffffffffffffn;
  function rotr64(x, n) { return ((x >> n) | (x << (64n - n))) & MASK64; }
  function blake2b256(input) {
    const data = typeof input === "string" ? new TextEncoder().encode(input) : input;
    const h = new BigUint64Array(B2B_IV);
    h[0] ^= 0x01010020n; // outlen=32, keylen=0, fanout=1, depth=1
    const v = new BigUint64Array(16);
    const m = new BigUint64Array(16);
    function compress(block, t, isLast) {
      for (let i = 0; i < 8; i++) { v[i] = h[i]; v[i + 8] = B2B_IV[i]; }
      v[12] ^= t & MASK64;
      v[13] ^= (t >> 64n) & MASK64;
      if (isLast) v[14] ^= MASK64;
      for (let i = 0; i < 16; i++) {
        let w = 0n;
        for (let b = 7; b >= 0; b--) w = (w << 8n) | BigInt(block[i * 8 + b]);
        m[i] = w;
      }
      function G(a, b, c, d, x, y) {
        v[a] = (v[a] + v[b] + x) & MASK64; v[d] = rotr64(v[d] ^ v[a], 32n);
        v[c] = (v[c] + v[d]) & MASK64;     v[b] = rotr64(v[b] ^ v[c], 24n);
        v[a] = (v[a] + v[b] + y) & MASK64; v[d] = rotr64(v[d] ^ v[a], 16n);
        v[c] = (v[c] + v[d]) & MASK64;     v[b] = rotr64(v[b] ^ v[c], 63n);
      }
      for (let r = 0; r < 12; r++) {
        const s = B2B_SIGMA[r];
        G(0,4,8,12,m[s[0]],m[s[1]]); G(1,5,9,13,m[s[2]],m[s[3]]);
        G(2,6,10,14,m[s[4]],m[s[5]]); G(3,7,11,15,m[s[6]],m[s[7]]);
        G(0,5,10,15,m[s[8]],m[s[9]]); G(1,6,11,12,m[s[10]],m[s[11]]);
        G(2,7,8,13,m[s[12]],m[s[13]]); G(3,4,9,14,m[s[14]],m[s[15]]);
      }
      for (let i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
    }
    let off = 0;
    const block = new Uint8Array(128);
    while (data.length - off > 128) {
      block.set(data.subarray(off, off + 128));
      off += 128;
      compress(block, BigInt(off), false);
    }
    block.fill(0);
    block.set(data.subarray(off));
    compress(block, BigInt(data.length), true);
    const out = new Uint8Array(32);
    for (let i = 0; i < 4; i++) {
      let w = h[i];
      for (let b = 0; b < 8; b++) { out[i * 8 + b] = Number(w & 0xffn); w >>= 8n; }
    }
    return out;
  }

  function cmpBytes(a, b) {
    const n = Math.min(a.length, b.length);
    for (let i = 0; i < n; i++) {
      if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
    }
    return a.length === b.length ? 0 : (a.length < b.length ? -1 : 1);
  }

  function concatBytes(...arrs) {
    let total = 0;
    for (const a of arrs) total += a.length;
    const out = new Uint8Array(total);
    let off = 0;
    for (const a of arrs) {
      out.set(a, off);
      off += a.length;
    }
    return out;
  }

  function putUInt32BE(v) {
    return new Uint8Array([(v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff]);
  }

  function putULongVlq(val) {
    let x = BigInt(val);
    const out = [];
    while (true) {
      if ((x & ~0x7fn) === 0n) { out.push(Number(x)); break; }
      out.push(Number((x & 0x7fn) | 0x80n));
      x >>= 7n;
    }
    return new Uint8Array(out);
  }

  function toHex(u8) {
    let s = "";
    for (let i = 0; i < u8.length; i++) s += u8[i].toString(16).padStart(2, "0");
    return s;
  }

  function makeLeaf(key, value, nextKey) {
    return { kind: "leaf", key, value, nextKey, visited: false, isNew: true, label: null };
  }

  function makeInternal(key, left, right, balance) {
    return { kind: "internal", key, left, right, balance, visited: false, isNew: true, label: null };
  }

  function updateLeaf(node, key, value, nextKey) {
    if (node.isNew) {
      node.key = key;
      node.value = value;
      node.nextKey = nextKey;
      node.label = null;
      return node;
    }
    return makeLeaf(key, value, nextKey);
  }

  function updateInternal(node, left, right, balance) {
    if (node.isNew) {
      node.left = left;
      node.right = right;
      node.balance = balance;
      node.label = null;
      return node;
    }
    return makeInternal(node.key, left, right, balance);
  }

  function resetTree(node) {
    if (!node) return;
    const wasNew = node.isNew;
    node.isNew = false;
    node.visited = false;
    if (wasNew && node.kind === "internal") {
      resetTree(node.left);
      resetTree(node.right);
    }
  }

  class BatchAVLProver {
    constructor(keyLength, valueLengthOpt, blake2b256Fn) {
      this.keyLength = keyLength;
      this.valueLengthOpt = (valueLengthOpt === undefined || valueLengthOpt === null) ? null : valueLengthOpt;
      this.blake2b256 = blake2b256Fn || blake2b256;
      this.negInf = new Uint8Array(keyLength); // all 0x00
      this.posInf = new Uint8Array(keyLength).fill(0xff);
      this.height = 0;
      const initVal = new Uint8Array(this.valueLengthOpt === null ? 0 : this.valueLengthOpt);
      this.root = makeLeaf(this.negInf, initVal, this.posInf);
      this.root.isNew = false;
      this.root.visited = false;
      this.oldTopNode = this.root;
      this.directions = [];
      this.directionsBitLen = 0;
      this.found = false;
    }

    computeLabel(node) {
      if (node.label) return node.label;
      if (node.kind === "leaf") {
        node.label = this.blake2b256(concatBytes(new Uint8Array([0]), node.key, node.value, node.nextKey));
        return node.label;
      }
      const l = this.computeLabel(node.left);
      const r = this.computeLabel(node.right);
      node.label = this.blake2b256(concatBytes(new Uint8Array([1, node.balance & 0xff]), l, r));
      return node.label;
    }

    digest() {
      const lbl = this.computeLabel(this.root);
      const out = new Uint8Array(33);
      out.set(lbl, 0);
      out[32] = this.height & 0xff;
      return out;
    }

    digestHex() {
      return toHex(this.digest());
    }

    _pushDir(isLeft) {
      if ((this.directionsBitLen & 7) === 0) {
        this.directions.push(isLeft ? 1 : 0);
      } else if (isLeft) {
        this.directions[this.directionsBitLen >> 3] |= (1 << (this.directionsBitLen & 7));
      }
      this.directionsBitLen += 1;
    }

    _nextDirectionIsLeft(key, internalNode) {
      let ret;
      if (this.found) {
        ret = true;
      } else {
        const c = cmpBytes(key, internalNode.key);
        if (c === 0) {
          this.found = true;
          ret = false;
        } else if (c < 0) {
          ret = true;
        } else {
          ret = false;
        }
      }
      this._pushDir(ret);
      return ret;
    }

    _doubleLeftRotate(curRoot, leftChild, rightChild) {
      const newRoot = rightChild.left;
      const b = newRoot.balance;
      const newLeftBal = b === 1 ? -1 : 0;
      const newRightBal = b === -1 ? 1 : 0;
      const newLeft = updateInternal(curRoot, leftChild, newRoot.left, newLeftBal);
      const newRight = updateInternal(rightChild, newRoot.right, rightChild.right, newRightBal);
      return updateInternal(newRoot, newLeft, newRight, 0);
    }

    _doubleRightRotate(curRoot, leftChild, rightChild) {
      const newRoot = leftChild.right;
      const b = newRoot.balance;
      const newLeftBal = b === 1 ? -1 : 0;
      const newRightBal = b === -1 ? 1 : 0;
      const newRight = updateInternal(curRoot, newRoot.right, rightChild, newRightBal);
      const newLeft = updateInternal(leftChild, leftChild.left, newRoot.left, newLeftBal);
      return updateInternal(newRoot, newLeft, newRight, 0);
    }

    _addNode(leafNode, key, value) {
      const nextK = leafNode.nextKey;
      const leftLeaf = updateLeaf(leafNode, leafNode.key, leafNode.value, key);
      const rightLeaf = makeLeaf(key, value, nextK);
      return makeInternal(key, leftLeaf, rightLeaf, 0);
    }

    _modifyHelper(rNode, key, op) {
      if (rNode.kind === "leaf") {
        const matched = this.found;
        this.found = false;
        if (matched) {
          if (op.type === "lookup") {
            rNode.visited = true;
            return { node: rNode, changed: false, heightInc: false, oldVal: rNode.value };
          }
          if (op.type === "insert") {
            throw new Error("Key already exists in AVL+ tree");
          }
          if (op.type === "update") {
            if (this.valueLengthOpt !== null && op.value.length !== this.valueLengthOpt) {
              throw new Error("Value length mismatch");
            }
            const oldVal = rNode.value;
            const rNew = updateLeaf(rNode, rNode.key, op.value, rNode.nextKey);
            rNode.visited = true;
            return { node: rNew, changed: true, heightInc: false, oldVal };
          }
          throw new Error("Unsupported op: " + op.type);
        } else {
          if (op.type === "lookup") {
            rNode.visited = true;
            return { node: rNode, changed: false, heightInc: false, oldVal: null };
          }
          if (op.type === "update") {
            throw new Error("Key not found for AVL+ update");
          }
          if (op.type === "insert") {
            if (this.valueLengthOpt !== null && op.value.length !== this.valueLengthOpt) {
              throw new Error("Value length mismatch");
            }
            rNode.visited = true;
            return { node: this._addNode(rNode, key, op.value), changed: true, heightInc: true, oldVal: null };
          }
          throw new Error("Unsupported op: " + op.type);
        }
      } else {
        if (this._nextDirectionIsLeft(key, rNode)) {
          const res = this._modifyHelper(rNode.left, key, op);
          rNode.visited = true;
          if (res.changed) {
            if (res.heightInc && rNode.balance < 0) {
              if (res.node.balance < 0) {
                const newR = updateInternal(rNode, res.node.right, rNode.right, 0);
                return { node: updateInternal(res.node, res.node.left, newR, 0), changed: true, heightInc: false, oldVal: res.oldVal };
              } else {
                return { node: this._doubleRightRotate(rNode, res.node, rNode.right), changed: true, heightInc: false, oldVal: res.oldVal };
              }
            } else {
              const myHeightInc = res.heightInc && rNode.balance === 0;
              const nextBal = res.heightInc ? rNode.balance - 1 : rNode.balance;
              return { node: updateInternal(rNode, res.node, rNode.right, nextBal), changed: true, heightInc: myHeightInc, oldVal: res.oldVal };
            }
          } else {
            return { node: rNode, changed: false, heightInc: false, oldVal: res.oldVal };
          }
        } else {
          const res = this._modifyHelper(rNode.right, key, op);
          rNode.visited = true;
          if (res.changed) {
            if (res.heightInc && rNode.balance > 0) {
              if (res.node.balance > 0) {
                const newR = updateInternal(rNode, rNode.left, res.node.left, 0);
                return { node: updateInternal(res.node, newR, res.node.right, 0), changed: true, heightInc: false, oldVal: res.oldVal };
              } else {
                return { node: this._doubleLeftRotate(rNode, rNode.left, res.node), changed: true, heightInc: false, oldVal: res.oldVal };
              }
            } else {
              const myHeightInc = res.heightInc && rNode.balance === 0;
              const nextBal = res.heightInc ? rNode.balance + 1 : rNode.balance;
              return { node: updateInternal(rNode, rNode.left, res.node, nextBal), changed: true, heightInc: myHeightInc, oldVal: res.oldVal };
            }
          } else {
            return { node: rNode, changed: false, heightInc: false, oldVal: res.oldVal };
          }
        }
      }
    }

    _performOp(key, op) {
      if (key.length !== this.keyLength) throw new Error("Key length mismatch");
      if (cmpBytes(key, this.negInf) <= 0 || cmpBytes(key, this.posInf) >= 0) {
        throw new Error("Key out of (-inf, +inf) bounds");
      }
      const savedBitLen = this.directionsBitLen;
      this.found = false;
      try {
        const res = this._modifyHelper(this.root, key, op);
        if (res.heightInc) this.height += 1;
        this.root = res.node;
        return res.oldVal;
      } catch (err) {
        const oldByteLen = (savedBitLen + 7) >> 3;
        this.directions.length = oldByteLen;
        this.directionsBitLen = savedBitLen;
        if ((savedBitLen & 7) > 0) {
          this.directions[this.directions.length - 1] &= ((1 << (savedBitLen & 7)) - 1);
        }
        this.found = false;
        throw err;
      }
    }

    insert(key, value) { return this._performOp(key, { type: "insert", value }); }
    update(key, value) { return this._performOp(key, { type: "update", value }); }
    lookup(key) { return this._performOp(key, { type: "lookup" }); }

    _packTree(node, chunks, state) {
      if (!node.visited) {
        chunks.push(new Uint8Array([LABEL_PACK]));
        chunks.push(this.computeLabel(node));
        state.prevLeafAvail = false;
      } else {
        node.visited = false;
        if (node.kind === "leaf") {
          chunks.push(new Uint8Array([LEAF_PACK]));
          if (!state.prevLeafAvail) chunks.push(node.key);
          chunks.push(node.nextKey);
          if (this.valueLengthOpt === null) chunks.push(putUInt32BE(node.value.length));
          chunks.push(node.value);
          state.prevLeafAvail = true;
        } else {
          this._packTree(node.left, chunks, state);
          this._packTree(node.right, chunks, state);
          chunks.push(new Uint8Array([node.balance & 0xff]));
        }
      }
    }

    generateProof() {
      const chunks = [];
      this._packTree(this.oldTopNode, chunks, { prevLeafAvail: false });
      chunks.push(new Uint8Array([END_PACK]));
      chunks.push(new Uint8Array(this.directions));
      resetTree(this.root);
      this.directions = [];
      this.directionsBitLen = 0;
      this.oldTopNode = this.root;
      return concatBytes(...chunks);
    }
  }

  /**
   * Encode Sigma `SAvlTree` constant (`0x64 || digest33 || flags || VLQ(keyLen) || valueLengthOpt`).
   * flags: 0x01=InsertOnly, 0x07=AllOperations (Insert+Update+Remove).
   */
  function encodeAvlTreeConstant(digest33, flags, keyLength, valueLengthOpt) {
    if (digest33.length !== 33) throw new Error("AvlTree digest must be 33 bytes");
    const parts = [
      new Uint8Array([0x64]),
      digest33,
      new Uint8Array([flags & 0xff]),
      putULongVlq(keyLength)
    ];
    if (valueLengthOpt === null || valueLengthOpt === undefined) {
      parts.push(new Uint8Array([0x00]));
    } else {
      parts.push(new Uint8Array([0x01]), putULongVlq(valueLengthOpt));
    }
    return concatBytes(...parts);
  }

  const api = { BatchAVLProver, encodeAvlTreeConstant, blake2b256, toHex };
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else {
    root.ErgoAvlProver = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : window);
