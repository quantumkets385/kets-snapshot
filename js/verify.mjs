// standalone browser and node verifier for kets hashed-shard snapshots

export const DEFAULT_SALT = "kets:lookup:v1";
const SHARD_COUNT = 4096;
const TOP_NODE_COUNT = 8191;
const TOP_TREE_BYTES = 16 + 32 + TOP_NODE_COUNT * 32;
const BLOCKS_PER_DAY = 7200;

const RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const ROT = [
  1n, 3n, 6n, 10n, 15n, 21n, 28n, 36n, 45n, 55n, 2n, 14n,
  27n, 41n, 56n, 8n, 25n, 43n, 62n, 18n, 39n, 61n, 20n, 44n,
];
const PILN = [
  10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
  15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];
const MASK64 = 0xffffffffffffffffn;
const ENC = new TextEncoder();

function rotl64(x, n) {
  return ((x << n) | (x >> (64n - n))) & MASK64;
}

function keccakF1600(st) {
  const bc = new BigUint64Array(5);
  for (let r = 0; r < 24; r++) {
    for (let i = 0; i < 5; i++) {
      bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
    }
    for (let i = 0; i < 5; i++) {
      const t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1n);
      for (let j = 0; j < 25; j += 5) st[j + i] ^= t;
    }
    let t = st[1];
    for (let i = 0; i < 24; i++) {
      const j = PILN[i];
      const tmp = st[j];
      st[j] = rotl64(t, ROT[i]);
      t = tmp;
    }
    for (let j = 0; j < 25; j += 5) {
      for (let i = 0; i < 5; i++) bc[i] = st[j + i];
      for (let i = 0; i < 5; i++) {
        st[j + i] ^= (~bc[(i + 1) % 5] & MASK64) & bc[(i + 2) % 5];
      }
    }
    st[0] ^= RC[r];
  }
}

// ethereum keccak-256 (0x01 pad, rate 136)
export function keccak256(input) {
  const bytes = input instanceof Uint8Array ? input : ENC.encode(String(input));
  const st = new BigUint64Array(25);
  const rate = 136;
  let off = 0;

  while (bytes.length - off >= rate) {
    const dv = new DataView(bytes.buffer, bytes.byteOffset + off, rate);
    for (let i = 0; i < 17; i++) st[i] ^= dv.getBigUint64(i * 8, true);
    keccakF1600(st);
    off += rate;
  }

  const blk = new Uint8Array(rate);
  const rem = bytes.length - off;
  if (rem > 0) blk.set(bytes.subarray(off), 0);
  blk[rem] ^= 0x01;
  blk[rate - 1] ^= 0x80;
  const dv = new DataView(blk.buffer);
  for (let i = 0; i < 17; i++) st[i] ^= dv.getBigUint64(i * 8, true);
  keccakF1600(st);

  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  for (let i = 0; i < 4; i++) odv.setBigUint64(i * 8, st[i], true);
  return out;
}

export function hexToBytes(hex, expectedLen) {
  const s = hex.trim().toLowerCase().replace(/^0x/, "");
  if (s.length % 2 !== 0 || !/^[0-9a-f]*$/.test(s)) {
    throw new Error(`invalid hex string: ${hex}`);
  }
  const len = s.length / 2;
  if (expectedLen !== undefined && len !== expectedLen) {
    throw new Error(`expected ${expectedLen} bytes, got ${len}`);
  }
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes) {
  let s = "0x";
  for (let i = 0; i < bytes.length; i++) {
    s += bytes[i].toString(16).padStart(2, "0");
  }
  return s;
}

export function cmpBytes(a, b) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  }
  return a.length - b.length;
}

export function parseAddress(addr) {
  return hexToBytes(addr, 20);
}

export function lookupKey(addr20, salt = DEFAULT_SALT) {
  const saltBytes = salt instanceof Uint8Array ? salt : ENC.encode(salt);
  const buf = new Uint8Array(saltBytes.length + 20);
  buf.set(saltBytes, 0);
  buf.set(addr20, saltBytes.length);
  return keccak256(buf);
}

export function shardIdFromKey(key32) {
  return ((key32[0] << 4) | (key32[1] >>> 4)) & 0x0fff;
}

export function shardIdHex(key32) {
  return shardIdFromKey(key32).toString(16).padStart(3, "0");
}

export function packExposure(ltx, lastBlock, balGwei, headBlock) {
  const tierCode = ltx >= 100 ? 3 : ltx >= 10 ? 2 : 1;
  const txs16 = Math.min(65535, Math.max(0, Math.floor(ltx)));
  const b10 = Math.min(1023, Math.floor(balGwei / 1_000_000));
  const age = Math.max(0, headBlock - lastBlock);
  let rec = 0;
  if (age <= 30 * BLOCKS_PER_DAY) rec = 4;
  else if (age <= 90 * BLOCKS_PER_DAY) rec = 3;
  else if (age <= 180 * BLOCKS_PER_DAY) rec = 2;
  else if (age <= 365 * BLOCKS_PER_DAY) rec = 1;
  return (((tierCode << 30) | (txs16 << 14) | (b10 << 4) | rec) >>> 0);
}

export function unpackExposure(v) {
  const u = v >>> 0;
  const tierCode = (u >>> 30) & 0x3;
  const tierNames = ["none", "low", "mid", "deep"];
  const lifetimeTxs = (u >>> 14) & 0xffff;
  const balMilliEth = (u >>> 4) & 0x3ff;
  const recencyCode = u & 0xf;
  const recencyLabels = ["12m-18m", "6m-12m", "3m-6m", "30d-3m", "<=30d"];
  return {
    tierCode,
    tier: tierNames[tierCode] || "none",
    lifetimeTxs,
    balMilliEth,
    balMinEth: +(balMilliEth / 1000).toFixed(3),
    recencyCode,
    recency: recencyLabels[recencyCode] || "unknown",
  };
}

export function computeLeaf(addr20, tier, exposureData, boxDNA) {
  const abi = new Uint8Array(128);
  abi.set(addr20, 12);
  abi[63] = tier & 0xff;
  const dv = new DataView(abi.buffer);
  dv.setUint32(92, exposureData >>> 0, false);
  dv.setUint32(124, boxDNA >>> 0, false);
  return keccak256(keccak256(abi));
}

export function hashPair(a, b) {
  const buf = new Uint8Array(64);
  if (cmpBytes(a, b) <= 0) {
    buf.set(a, 0);
    buf.set(b, 32);
  } else {
    buf.set(b, 0);
    buf.set(a, 32);
  }
  return keccak256(buf);
}

export function verifyProof(proof, root, leaf) {
  let h = leaf;
  for (const sib of proof) h = hashPair(h, sib);
  return cmpBytes(h, root) === 0;
}

export function parseShard(buf) {
  const u8 = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  if (u8.length < 16) throw new Error("shard buffer too short");
  if (u8[0] !== 0x4b || u8[1] !== 0x53 || u8[2] !== 0x48 || u8[3] !== 0x44) {
    throw new Error("invalid shard magic");
  }
  const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
  const version = dv.getUint32(4, true);
  if (version !== 1) throw new Error(`unsupported shard version: ${version}`);
  const count = dv.getUint32(8, true);
  const expected = 16 + count * 64;
  if (u8.length !== expected) {
    throw new Error(`shard size mismatch: expected ${expected}, got ${u8.length}`);
  }
  return { u8, dv, count, recOff: 16, leafOff: 16 + count * 32 };
}

export function parseTopTree(buf) {
  const u8 = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  if (u8.length !== TOP_TREE_BYTES) {
    throw new Error(`top-tree size mismatch: expected ${TOP_TREE_BYTES}, got ${u8.length}`);
  }
  if (u8[0] !== 0x4b || u8[1] !== 0x45 || u8[2] !== 0x54 || u8[3] !== 0x53) {
    throw new Error("invalid top-tree magic");
  }
  const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
  const version = dv.getUint32(4, true);
  const sc = dv.getUint32(8, true);
  if (version !== 1 || sc !== SHARD_COUNT) {
    throw new Error(`unsupported top-tree header: v${version} shards=${sc}`);
  }
  const root = u8.subarray(16, 48);
  const lastNode = u8.subarray(48 + (TOP_NODE_COUNT - 1) * 32, 48 + TOP_NODE_COUNT * 32);
  if (cmpBytes(root, lastNode) !== 0) {
    throw new Error("top-tree header root disagrees with level-12 root");
  }
  return { u8, root, nodesOff: 48 };
}

export function buildShardProof(shard, targetIdx) {
  if (targetIdx < 0 || targetIdx >= shard.count) {
    throw new Error("leaf index out of bounds");
  }
  let level = [];
  for (let i = 0; i < shard.count; i++) {
    const p = shard.leafOff + i * 32;
    level.push(shard.u8.subarray(p, p + 32));
  }
  const proof = [];
  let idx = targetIdx;
  while (level.length > 1) {
    const sibIdx = idx ^ 1;
    if (sibIdx < level.length) proof.push(level[sibIdx].slice());
    const next = [];
    for (let i = 0; i + 1 < level.length; i += 2) {
      next.push(hashPair(level[i], level[i + 1]));
    }
    if (level.length & 1) next.push(level[level.length - 1]);
    level = next;
    idx >>>= 1;
  }
  return { proof, shardRoot: level[0] };
}

export function buildTopProof(top, sid) {
  if (sid < 0 || sid >= SHARD_COUNT) throw new Error("shard id out of range");
  const proof = [];
  let levelOff = 0;
  let levelLen = SHARD_COUNT;
  let idx = sid;
  while (levelLen > 1) {
    const sib = idx ^ 1;
    const p = top.nodesOff + (levelOff + sib) * 32;
    proof.push(top.u8.subarray(p, p + 32).slice());
    levelOff += levelLen;
    levelLen >>>= 1;
    idx >>>= 1;
  }
  return proof;
}

export function lookupInBuffers(addrHex, shardBuf, topBuf, salt = DEFAULT_SALT) {
  const addr20 = parseAddress(addrHex);
  const lk = lookupKey(addr20, salt);
  const sid = shardIdFromKey(lk);
  const key16 = lk.subarray(0, 16);
  const shard = parseShard(shardBuf);
  const top = parseTopTree(topBuf);

  // lower-bound binary search handles any theoretical 128-bit prefix tie
  let lo = 0;
  let hi = shard.count;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    const p = shard.recOff + mid * 32;
    if (cmpBytes(shard.u8.subarray(p, p + 16), key16) < 0) lo = mid + 1;
    else hi = mid;
  }

  for (let i = lo; i < shard.count; i++) {
    const p = shard.recOff + i * 32;
    if (cmpBytes(shard.u8.subarray(p, p + 16), key16) !== 0) break;
    const leafIndex = shard.dv.getUint32(p + 16, true);
    const tier = shard.u8[p + 20];
    const exposureData = shard.dv.getUint32(p + 24, true);
    const boxDNA = shard.dv.getUint32(p + 28, true);

    const leaf = computeLeaf(addr20, tier, exposureData, boxDNA);
    const stored = shard.u8.subarray(shard.leafOff + leafIndex * 32, shard.leafOff + (leafIndex + 1) * 32);
    if (cmpBytes(leaf, stored) !== 0) continue;

    const { proof: shardProof, shardRoot } = buildShardProof(shard, leafIndex);
    const expectedShardRoot = top.u8.subarray(top.nodesOff + sid * 32, top.nodesOff + (sid + 1) * 32);
    if (cmpBytes(shardRoot, expectedShardRoot) !== 0) {
      throw new Error(`shard ${shardIdHex(lk)} root mismatch against top-tree`);
    }
    const topProof = buildTopProof(top, sid);
    const proof = [...shardProof, ...topProof];
    const eligible = verifyProof(proof, top.root, leaf);

    return {
      eligible,
      shardId: shardIdHex(lk),
      lookupKey: bytesToHex(lk),
      tier,
      exposureData,
      exposure: unpackExposure(exposureData),
      boxDNA,
      leaf: bytesToHex(leaf),
      proof: proof.map(bytesToHex),
      root: bytesToHex(top.root),
    };
  }

  return {
    eligible: false,
    shardId: shardIdHex(lk),
    lookupKey: bytesToHex(lk),
  };
}
