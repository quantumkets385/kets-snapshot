use std::fs;
use std::path::Path;

use crate::merkle::{
    compute_leaf, hash_pair, lookup_key, parse_hex, shard_id, unpack_exposure, verify_proof,
    Exposure,
};

pub const SHARD_COUNT: usize = 4096;
pub const TOP_NODE_COUNT: usize = 8191;
pub const TOP_TREE_BYTES: usize = 16 + 32 + TOP_NODE_COUNT * 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShardRecord {
    pub key16: [u8; 16],
    pub leaf_index: u32,
    pub tier: u8,
    pub exposure_data: u32,
    pub box_dna: u32,
}

#[derive(Debug, Clone)]
pub struct Shard {
    pub records: Vec<ShardRecord>,
    pub leaves: Vec<[u8; 32]>,
}

#[derive(Debug, Clone)]
pub struct TopTree {
    pub root: [u8; 32],
    pub nodes: Vec<[u8; 32]>,
}

#[derive(Debug, Clone)]
pub struct LookupResult {
    pub eligible: bool,
    pub shard_id: u16,
    pub lookup_key: [u8; 32],
    pub tier: u8,
    pub exposure_data: u32,
    pub exposure: Exposure,
    pub box_dna: u32,
    pub leaf: [u8; 32],
    pub proof: Vec<[u8; 32]>,
    pub root: [u8; 32],
}

pub fn parse_shard(buf: &[u8]) -> Result<Shard, String> {
    if buf.len() < 16 {
        return Err("shard buffer too short".to_string());
    }
    if &buf[0..4] != b"KSHD" {
        return Err("invalid shard magic".to_string());
    }
    let ver = u32::from_le_bytes(buf[4..8].try_into().unwrap());
    if ver != 1 {
        return Err(format!("unsupported shard version: {}", ver));
    }
    let count = u32::from_le_bytes(buf[8..12].try_into().unwrap()) as usize;
    let expected = 16usize
        .checked_add(count.checked_mul(64).ok_or("shard size overflow")?)
        .ok_or("shard size overflow")?;
    if buf.len() != expected {
        return Err(format!(
            "shard size mismatch: expected {}, got {}",
            expected,
            buf.len()
        ));
    }

    let mut records = Vec::with_capacity(count);
    let rec_off = 16usize;
    for i in 0..count {
        let p = rec_off + i * 32;
        let mut key16 = [0u8; 16];
        key16.copy_from_slice(&buf[p..p + 16]);
        let leaf_index = u32::from_le_bytes(buf[p + 16..p + 20].try_into().unwrap());
        let tier = buf[p + 20];
        let exposure_data = u32::from_le_bytes(buf[p + 24..p + 28].try_into().unwrap());
        let box_dna = u32::from_le_bytes(buf[p + 28..p + 32].try_into().unwrap());
        records.push(ShardRecord {
            key16,
            leaf_index,
            tier,
            exposure_data,
            box_dna,
        });
    }

    let mut leaves = Vec::with_capacity(count);
    let leaf_off = 16 + count * 32;
    for i in 0..count {
        let p = leaf_off + i * 32;
        let mut leaf = [0u8; 32];
        leaf.copy_from_slice(&buf[p..p + 32]);
        leaves.push(leaf);
    }

    Ok(Shard { records, leaves })
}

pub fn parse_top_tree(buf: &[u8]) -> Result<TopTree, String> {
    if buf.len() != TOP_TREE_BYTES {
        return Err(format!(
            "top-tree size mismatch: expected {}, got {}",
            TOP_TREE_BYTES,
            buf.len()
        ));
    }
    if &buf[0..4] != b"KETS" {
        return Err("invalid top-tree magic".to_string());
    }
    let ver = u32::from_le_bytes(buf[4..8].try_into().unwrap());
    let sc = u32::from_le_bytes(buf[8..12].try_into().unwrap()) as usize;
    if ver != 1 || sc != SHARD_COUNT {
        return Err(format!(
            "unsupported top-tree header: v{} shards={}",
            ver, sc
        ));
    }

    let mut root = [0u8; 32];
    root.copy_from_slice(&buf[16..48]);

    let mut nodes = Vec::with_capacity(TOP_NODE_COUNT);
    for i in 0..TOP_NODE_COUNT {
        let p = 48 + i * 32;
        let mut node = [0u8; 32];
        node.copy_from_slice(&buf[p..p + 32]);
        nodes.push(node);
    }
    if nodes[TOP_NODE_COUNT - 1] != root {
        return Err("top-tree header root disagrees with level-12 root".to_string());
    }
    Ok(TopTree { root, nodes })
}

pub fn build_shard_proof(
    leaves: &[[u8; 32]],
    target_idx: usize,
) -> Result<(Vec<[u8; 32]>, [u8; 32]), String> {
    if target_idx >= leaves.len() {
        return Err("leaf index out of bounds".to_string());
    }
    let mut proof = Vec::new();
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    let mut idx = target_idx;

    while level.len() > 1 {
        let sib_idx = idx ^ 1;
        if sib_idx < level.len() {
            proof.push(level[sib_idx]);
        }
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0usize;
        while i + 1 < level.len() {
            next.push(hash_pair(&level[i], &level[i + 1]));
            i += 2;
        }
        if level.len() & 1 == 1 {
            next.push(level[level.len() - 1]);
        }
        level = next;
        idx >>= 1;
    }
    Ok((proof, level[0]))
}

pub fn build_top_proof(top: &TopTree, sid: u16) -> Result<Vec<[u8; 32]>, String> {
    let mut idx = sid as usize;
    if idx >= SHARD_COUNT {
        return Err("shard id out of range".to_string());
    }
    let mut proof = Vec::with_capacity(12);
    let mut level_off = 0usize;
    let mut level_len = SHARD_COUNT;
    while level_len > 1 {
        let sib = idx ^ 1;
        proof.push(top.nodes[level_off + sib]);
        level_off += level_len;
        level_len >>= 1;
        idx >>= 1;
    }
    Ok(proof)
}

pub fn lookup_in_buffers(
    addr: &[u8; 20],
    salt: &[u8],
    shard: &Shard,
    top: &TopTree,
) -> Result<Option<LookupResult>, String> {
    let lk = lookup_key(salt, addr);
    let sid = shard_id(&lk);
    let mut key16 = [0u8; 16];
    key16.copy_from_slice(&lk[..16]);

    // binary search lower bound to handle any theoretical 128-bit prefix tie
    let pos = shard.records.partition_point(|r| r.key16 < key16);
    let mut idx = pos;
    while idx < shard.records.len() && shard.records[idx].key16 == key16 {
        let rec = shard.records[idx];
        let leaf_idx = rec.leaf_index as usize;
        if leaf_idx >= shard.leaves.len() {
            return Err("record leaf index out of bounds".to_string());
        }
        let leaf = compute_leaf(addr, rec.tier, rec.exposure_data, rec.box_dna);
        if leaf == shard.leaves[leaf_idx] {
            let (mut proof, shard_root) = build_shard_proof(&shard.leaves, leaf_idx)?;
            if shard_root != top.nodes[sid as usize] {
                return Err(format!("shard {:03x} root mismatch against top-tree", sid));
            }
            let top_proof = build_top_proof(top, sid)?;
            proof.extend(top_proof);
            let ok = verify_proof(&proof, &top.root, &leaf);
            return Ok(Some(LookupResult {
                eligible: ok,
                shard_id: sid,
                lookup_key: lk,
                tier: rec.tier,
                exposure_data: rec.exposure_data,
                exposure: unpack_exposure(rec.exposure_data),
                box_dna: rec.box_dna,
                leaf,
                proof,
                root: top.root,
            }));
        }
        idx += 1;
    }
    Ok(None)
}

pub fn lookup_local(dir: &Path, addr_hex: &str) -> Result<Option<LookupResult>, String> {
    let addr = parse_hex::<20>(addr_hex)?;
    let man_raw = fs::read_to_string(dir.join("manifest.json"))
        .map_err(|e| format!("failed reading manifest.json: {}", e))?;
    let salt = extract_json_str(&man_raw, "salt")?;
    let root_hex = extract_json_str(&man_raw, "eligibility_root")?;
    let expected_root = parse_hex::<32>(&root_hex)?;

    let top_bytes = fs::read(dir.join("top-tree.bin"))
        .map_err(|e| format!("failed reading top-tree.bin: {}", e))?;
    let top = parse_top_tree(&top_bytes)?;
    if top.root != expected_root {
        return Err("manifest eligibility_root disagrees with top-tree.bin".to_string());
    }

    let lk = lookup_key(salt.as_bytes(), &addr);
    let sid = shard_id(&lk);
    let shard_path = dir.join("shards").join(format!("{:03x}.bin", sid));
    let shard_bytes =
        fs::read(&shard_path).map_err(|e| format!("failed reading {:?}: {}", shard_path, e))?;
    let shard = parse_shard(&shard_bytes)?;

    lookup_in_buffers(&addr, salt.as_bytes(), &shard, &top)
}

pub(crate) fn extract_json_str(src: &str, key: &str) -> Result<String, String> {
    let pat = format!("\"{}\"", key);
    let start = src
        .find(&pat)
        .ok_or_else(|| format!("missing json key: {}", key))?
        + pat.len();
    let rest = &src[start..];
    let colon = rest.find(':').ok_or("malformed json key separator")?;
    let after = rest[colon + 1..].trim_start();
    if !after.starts_with('"') {
        return Err(format!("expected string value for key: {}", key));
    }
    let mut out = String::new();
    let bytes = after.as_bytes();
    let mut i = 1usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            return Ok(out);
        }
        if b == b'\\' && i + 1 < bytes.len() {
            i += 1;
            out.push(bytes[i] as char);
        } else {
            out.push(b as char);
        }
        i += 1;
    }
    Err(format!("unterminated string for key: {}", key))
}
