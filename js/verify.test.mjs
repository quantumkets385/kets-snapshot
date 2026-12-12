import test from "node:test";
import assert from "node:assert/strict";

import {
  DEFAULT_SALT,
  bytesToHex,
  computeLeaf,
  hashPair,
  hexToBytes,
  keccak256,
  lookupInBuffers,
  lookupKey,
  packExposure,
  parseAddress,
  shardIdFromKey,
  shardIdHex,
  unpackExposure,
  verifyProof,
} from "./verify.mjs";

const ROOT_HEX = "0xde0234f242d3db1a6de26efe1e04c99768ecff63017a7342b3d1dc8288d6dbc0";
const SAMPLE_ADDR = "0xd8da6bf26964af9d7eed9e03e53415d37aa96045";
const SAMPLE_LK = "0xd04709d42213c1d59f12aea86372bbe6f11e5681b86c10baaf26c0f1cdad2e7d";
const SAMPLE_LEAF = "0x30c8ebbcbfcb2da909bf692f885e9800a2afbb2049b990b9162b0d267c83163d";
const SAMPLE_EXPOSURE = 3319201780;

const SAMPLE_PROOF_HEX = [
  "0xbfe79f450e4e57f56549f972e28e1ccc17fa5e7f9d39749e837524592d287086",
  "0xef51229ef9afc1de964a465387beaadfb92e606cafd79961418ebe1e7c1ee9f0",
  "0xd081ef0128c1d13195b43dacaba9322e8a6acf21363e1324689a478499c6e7b1",
  "0x50160374d77c2a315d12b03f1cebf2fd2912c81845bbd3890143d4ffe55c0fda",
  "0xb4801373a50161d9921ffaff3427603d9d2f14826542df5a48b4697c16f507b2",
  "0xe04d2c6e26dce8c29ff07d456ff6b41b24b992294daea83830ad0aafd652cd10",
  "0x203a1c9aa6db06556ded885c0673beee2f884907dc17babdef06277198a796c5",
  "0x04a3e3574e84d0c7b1614bd6cd7d0a4f950eab844a16e4cb6073cfca923fb4e4",
  "0xbe74f8e92ca506576acb92fce56ee31ea7af5bb07214ddc511018a2336556816",
  "0x17bea5e8e79113cdf490abf18d91bafced5676e3e289861bfcb2191e2d90ab3d",
  "0x8058603c0d0271b3a2c20ef3e3d186fb5bc38043be011c23fab4d2cb1e9e9240",
  "0x96990dbc3e67971e2d30cdbc67a3cd59049f5d1461e88550282b759f035f2ad1",
  "0x5c5fc3a976a7cc245761fca5d605d5aa21a422a200577cd12e5d7dde6b262cbb",
  "0x20b8504a321e9dedca7f020d9586fd12d2f04f7ff8e9c3f079eb15268ae19a07",
  "0x83220a73a2236b9cf14baa36111e4870831638297b9ed584bd6ccb2eb474ff70",
  "0x469b6c2a2063f4fc8c0d7fbe6d9efeb2d40f72af90477b940c9aa2d89b1aa14a",
  "0x726a9152a4ecb953ba2e9d506a48740601f5a29b00be51ead48c9f9317926f9b",
  "0x862aa09f1c0ff22ddd6cec21c639b906547cf813783ac332c8cd56ffe4af544a",
  "0xfbb3f75e5c333e4b619a7ef8e028d96b01b894df5160b8d215471c752a17d211",
  "0x5ce4f2ea6c8faa91c74afde7d78983995ef82e256d4778cb67612b96a22a19dd",
  "0xa0c9fdade89d6b453a6b91bd4f12dac55bb6b38484ad8a0fd0e17ba633023428",
  "0x240e2768b9e549e95dcd34c1f5f21becc78c87ad4f5645793e981ee3f7b8a679",
];

test("keccak256 known vectors and block boundaries", () => {
  assert.equal(
    bytesToHex(keccak256("")),
    "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
  );
  assert.equal(
    bytesToHex(keccak256("abc")),
    "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
  );
  const d135 = keccak256(new Uint8Array(135).fill(0x61));
  const d136 = keccak256(new Uint8Array(136).fill(0x61));
  assert.notEqual(bytesToHex(d135), bytesToHex(d136));
});

test("sample address lookupKey, leaf, exposure, and 22-level proof", () => {
  const addr20 = parseAddress(SAMPLE_ADDR);
  const lk = lookupKey(addr20, DEFAULT_SALT);
  assert.equal(bytesToHex(lk), SAMPLE_LK);
  assert.equal(shardIdHex(lk), "d04");

  const leaf = computeLeaf(addr20, 1, SAMPLE_EXPOSURE, 0);
  assert.equal(bytesToHex(leaf), SAMPLE_LEAF);

  const root = hexToBytes(ROOT_HEX, 32);
  const proof = SAMPLE_PROOF_HEX.map((h) => hexToBytes(h, 32));
  assert.equal(verifyProof(proof, root, leaf), true);

  const ex = unpackExposure(SAMPLE_EXPOSURE);
  assert.equal(ex.tier, "deep");
  assert.equal(ex.lifetimeTxs, 5979);
  assert.equal(ex.balMinEth, 1.023);
  assert.equal(ex.recency, "<=30d");
  assert.equal(packExposure(5979, 26576057, 5836646707, 26594305), SAMPLE_EXPOSURE);
});

test("tampered inputs fail verification", () => {
  const addr20 = parseAddress(SAMPLE_ADDR);
  const root = hexToBytes(ROOT_HEX, 32);
  const proof = SAMPLE_PROOF_HEX.map((h) => hexToBytes(h, 32));

  const badAddr = addr20.slice();
  badAddr[19] ^= 1;
  assert.equal(verifyProof(proof, root, computeLeaf(badAddr, 1, SAMPLE_EXPOSURE, 0)), false);
  assert.equal(verifyProof(proof, root, computeLeaf(addr20, 2, SAMPLE_EXPOSURE, 0)), false);
  assert.equal(verifyProof(proof, root, computeLeaf(addr20, 1, SAMPLE_EXPOSURE ^ 1, 0)), false);
  assert.equal(verifyProof(proof, root, computeLeaf(addr20, 1, SAMPLE_EXPOSURE, 1)), false);

  const badProof = proof.map((p) => p.slice());
  badProof[0][0] ^= 0x80;
  assert.equal(verifyProof(badProof, root, computeLeaf(addr20, 1, SAMPLE_EXPOSURE, 0)), false);
});

test("synthetic shard and top-tree buffer roundtrip", () => {
  const addrHex = "0x1111111111111111111111111111111111111111";
  const missHex = "0x2222222222222222222222222222222222222222";
  const addr20 = parseAddress(addrHex);
  const lk = lookupKey(addr20, DEFAULT_SALT);
  const sid = shardIdFromKey(lk);
  const exp = packExposure(42, 26500000, 250000000, 26594305);
  const leaf = computeLeaf(addr20, 1, exp, 0);

  const recs = [
    { key16: new Uint8Array(16).fill(0x00), leaf: keccak256("pad0"), tier: 1, exp: 0, dna: 0 },
    { key16: lk.subarray(0, 16).slice(), leaf, tier: 1, exp, dna: 0 },
    { key16: new Uint8Array(16).fill(0xff), leaf: keccak256("pad2"), tier: 1, exp: 0, dna: 0 },
  ];

  const sbuf = new Uint8Array(16 + recs.length * 64);
  sbuf.set([0x4b, 0x53, 0x48, 0x44], 0);
  const sdv = new DataView(sbuf.buffer);
  sdv.setUint32(4, 1, true);
  sdv.setUint32(8, recs.length, true);
  for (let i = 0; i < recs.length; i++) {
    const p = 16 + i * 32;
    sbuf.set(recs[i].key16, p);
    sdv.setUint32(p + 16, i, true);
    sbuf[p + 20] = recs[i].tier;
    sdv.setUint32(p + 24, recs[i].exp, true);
    sdv.setUint32(p + 28, recs[i].dna, true);
    sbuf.set(recs[i].leaf, 16 + recs.length * 32 + i * 32);
  }

  const sroot = hashPair(hashPair(recs[0].leaf, recs[1].leaf), recs[2].leaf);
  const nodes = Array.from({ length: 8191 }, () => new Uint8Array(32));
  nodes[sid] = sroot;
  let off = 0;
  let len = 4096;
  while (len > 1) {
    const nextOff = off + len;
    const nextLen = len >>> 1;
    for (let i = 0; i < nextLen; i++) {
      nodes[nextOff + i] = hashPair(nodes[off + i * 2], nodes[off + i * 2 + 1]);
    }
    off = nextOff;
    len = nextLen;
  }
  const root = nodes[8190];

  const tbuf = new Uint8Array(16 + 32 + 8191 * 32);
  tbuf.set([0x4b, 0x45, 0x54, 0x53], 0);
  const tdv = new DataView(tbuf.buffer);
  tdv.setUint32(4, 1, true);
  tdv.setUint32(8, 4096, true);
  tbuf.set(root, 16);
  for (let i = 0; i < 8191; i++) tbuf.set(nodes[i], 48 + i * 32);

  const hit = lookupInBuffers(addrHex, sbuf, tbuf);
  assert.equal(hit.eligible, true);
  assert.equal(hit.exposure.lifetimeTxs, 42);
  assert.equal(hit.exposure.tier, "mid");

  const miss = lookupInBuffers(missHex, sbuf, tbuf);
  assert.equal(miss.eligible, false);
});
