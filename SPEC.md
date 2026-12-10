# Kets Snapshot Specification (v1)

This document specifies the frozen Ethereum mainnet eligibility snapshot at block `26,594,305`, the zero-plaintext 4,096-shard binary format, the Solidity-compatible Merkle leaf encoding, and the proof verification procedure.

## 1. Frozen Snapshot Parameters

| Parameter | Value |
| :--- | :--- |
| Chain | Ethereum Mainnet (`chainId = 1`) |
| Snapshot block | `26,594,305` |
| 18-month active exposed EOAs (network context) | `123,315,684` (`27,327,264.73 ETH`) |
| Eligibility criteria | `lifetime_txs >= 3`, `balance >= 0.01 ETH` (`10,000,000 Gwei`), active within 18 months |
| Eligible addresses | `2,973,247` (`0` duplicates) |
| Lookup domain salt | `kets:lookup:v1` (14 ASCII bytes) |
| Shard count | `4,096` (`000.bin` through `fff.bin`) |
| Shard size | `190,353,344` B total (`46,472` B avg, `52,944` B max, `637..827` entries/shard) |
| Top tree size | `262,160` B (`top-tree.bin`) |
| Eligibility root | `0xc9cffb28aef62725cf403bf7c25c70c1f2590d8fb0a7035e869b3dd1ca454fab` |

## 2. Exposure Tiers and Macro Distribution

Exposure tiers partition the `2,973,247` eligible addresses by `lifetime_txs`:

| Tier | Code | Rule | Count | Share |
| :--- | :---: | :--- | ---: | ---: |
| `low` | `1` | `3 <= lifetime_txs <= 9` | `1,230,346` | `41.38%` |
| `mid` | `2` | `10 <= lifetime_txs <= 99` | `1,325,455` | `44.58%` |
| `deep` | `3` | `lifetime_txs >= 100` | `417,446` | `14.04%` |

Aggregate `lifetime_txs` thresholds across all `2,973,247` eligible addresses:

| Threshold | Count | Share (Top %) | Strictly Below |
| :--- | ---: | ---: | ---: |
| `>= 3` | `2,973,247` | `100.00%` | `0.00%` |
| `>= 5` | `2,385,492` | `80.23%` | `19.77%` |
| `>= 10` | `1,742,901` | `58.62%` | `41.38%` |
| `>= 20` | `1,209,468` | `40.68%` | `59.32%` |
| `>= 50` | `685,247` | `23.05%` | `76.95%` |
| `>= 100` | `417,446` | `14.04%` | `85.96%` |
| `>= 200` | `241,479` | `8.12%` | `91.88%` |
| `>= 500` | `103,991` | `3.50%` | `96.50%` |
| `>= 1,000` | `50,628` | `1.70%` | `98.30%` |
| `>= 2,000` | `23,793` | `0.80%` | `99.20%` |
| `>= 5,000` | `8,956` | `0.30%` | `99.70%` |
| `>= 10,000` | `4,837` | `0.16%` | `99.84%` |

Exact `lifetime_txs` quantiles: `P25 = 5`, `P50 = 13`, `P75 = 44`, `P90 = 155`, `P95 = 346`, `P99 = 1,636`, `P99.9 = 18,728`.

## 3. Hash Primitive and Lookup Key

All hashes use Ethereum Keccak-256 (Keccak-f[1600], rate 136 bytes, capacity 64 bytes, domain padding `0x01` and final bit `0x80`; not NIST SHA3-256 `0x06`).

Given a 20-byte Ethereum address `addr20`:

```text
lookupKey = keccak256("kets:lookup:v1" || addr20)       // 34-byte input -> 32-byte digest
shardId   = (lookupKey[0] << 4) | (lookupKey[1] >> 4)   // 12-bit integer in [0, 4095]
key16     = lookupKey[0..16]                            // 16-byte lookup prefix stored in shard
```

The shard filename is `{shardId:03x}.bin` in lowercase hexadecimal (`000.bin`..`fff.bin`). No raw 20-byte address appears anywhere in the shard binaries or top tree.

## 4. Exposure Bitfield (`uint32 exposureData`)

Each eligible address packs four fields into one unsigned 32-bit integer:

```text
bits 30..31 (2b)  : tierCode   (1 = low [3..9], 2 = mid [10..99], 3 = deep [100+])
bits 14..29 (16b) : txs16      = min(65535, lifetime_txs)
bits  4..13 (10b) : balBucket  = min(1023, bal_gwei / 1_000_000)   // 0.001 ETH steps, max 1.023 ETH
bits  0..3  (4b)  : recency    (4: <=30d, 3: 30d-3m, 2: 3m-6m, 1: 6m-12m, 0: 12m-18m)
```

Recency uses `ageBlocks = headBlock - lastBlock` with `7,200` blocks/day (`30d = 216,000`, `90d = 648,000`, `180d = 1,296,000`, `365d = 2,628,000`).

## 5. Leaf Encoding and Sorted Merkle Rule

Leaves match OpenZeppelin `StandardMerkleTree` double-hashing to prevent second-preimage ambiguity between leaves and internal nodes:

```solidity
bytes32 inner = keccak256(abi.encode(addr, tier, exposureData, boxDNA));
bytes32 leaf  = keccak256(bytes.concat(inner));
```

`abi.encode(address, uint8, uint32, uint32)` produces 128 bytes of four 32-byte big-endian words:

- bytes `0..32`: 12 zero bytes followed by `addr20`
- bytes `32..64`: 31 zero bytes followed by `tier` (`1 = Whitelist`, `2 = Bluelist`)
- bytes `64..96`: 28 zero bytes followed by `exposureData` (big-endian u32)
- bytes `96..128`: 28 zero bytes followed by `boxDNA` (big-endian u32, `0` in base snapshot)

Internal Merkle nodes use OpenZeppelin `MerkleProof.verify` sorted pair hashing:

```text
hashPair(a, b) = keccak256(a || b)   if a <= b (unsigned 32-byte lexicographic)
               = keccak256(b || a)   otherwise
```

## 6. Binary File Formats

All integer fields in binary headers and shard records are little-endian unsigned integers.

### 6.1 `shards/{000..fff}.bin`

Total size is `16 + count * 64` bytes:

| Offset | Size | Description |
| :--- | :--- | :--- |
| `0` | `4` | ASCII magic `"KSHD"` |
| `4` | `4` | `version` (`uint32 LE`, must be `1`) |
| `8` | `4` | `count` (`uint32 LE`, number of entries in this shard) |
| `12` | `4` | `reserved` (`uint32 LE`, `0`) |
| `16` | `count * 32` | Sorted record table (`count` records, 32 bytes each) |
| `16 + count * 32` | `count * 32` | Leaf table (`count` 32-byte leaves ordered by `leafIndex`) |

Each 32-byte record is sorted ascending by the full 32-byte `lookupKey` (so `key16` is monotonically non-decreasing for binary search):

| Offset | Size | Field |
| :--- | :--- | :--- |
| `0` | `16` | `lookupKey[0..16]` |
| `16` | `4` | `leafIndex` (`uint32 LE`, index into the leaf table) |
| `20` | `1` | `tier` (`uint8`) |
| `21` | `3` | zero padding |
| `24` | `4` | `exposureData` (`uint32 LE`) |
| `28` | `4` | `boxDNA` (`uint32 LE`) |

### 6.2 `top-tree.bin`

Fixed size `262,160` bytes (`16 + 32 + 8191 * 32`):

| Offset | Size | Description |
| :--- | :--- | :--- |
| `0` | `4` | ASCII magic `"KETS"` |
| `4` | `4` | `version` (`uint32 LE`, must be `1`) |
| `8` | `4` | `shardCount` (`uint32 LE`, must be `4096`) |
| `12` | `4` | `reserved` (`uint32 LE`, `0`) |
| `16` | `32` | `eligibilityRoot` |
| `48` | `8191 * 32` | Level-order complete binary tree over the `4,096` shard roots |

Tree layout starting at byte offset `48`:

- level `0`: `4,096` shard roots at node indices `0..4095`
- level `1`: `2,048` parents at node indices `4096..6143`
- ...
- level `12`: single root at node index `8190` (must equal bytes `16..48`)

## 7. Proof Construction and Verification

1. Compute `lookupKey`, `shardId`, and `key16` from `addr20`.
2. Fetch `shards/{shardId:03x}.bin` and binary search the record table for `key16`. If absent, the address is not in the snapshot.
3. Read `(leafIndex, tier, exposureData, boxDNA)` and recompute `leaf = computeLeaf(addr20, tier, exposureData, boxDNA)`. Confirm `leaf == leaves[leafIndex]`.
4. Build `shardProof` from the `count` leaves: at each level, pair `(2i, 2i+1)` via `hashPair`; if level length is odd, promote the final unpaired node unchanged without appending a sibling. For `637..827` entries this yields up to 10 siblings and `shardRoot`. Confirm `shardRoot == topNodes[shardId]`.
5. Build `topProof` (fixed 12 siblings) from `top-tree.bin` by walking `idx = shardId`, recording sibling `idx ^ 1` at each level from `4096` down to `2`.
6. Concatenate `proof = shardProof || topProof` (22 levels for interior leaves; 21 if an unpaired tail promotion occurred).
7. Fold `h = leaf; for sib in proof { h = hashPair(h, sib); }` and check `h == eligibilityRoot`.
