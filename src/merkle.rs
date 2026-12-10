use crate::keccak::keccak256;

pub const DEFAULT_SALT: &str = "kets:lookup:v1";
pub const BLOCKS_PER_DAY: u64 = 7200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exposure {
    pub tier_code: u8,
    pub lifetime_txs: u16,
    pub bal_milli_eth: u16,
    pub recency_code: u8,
}

impl Exposure {
    pub fn tier_name(&self) -> &'static str {
        match self.tier_code {
            1 => "low",
            2 => "mid",
            3 => "deep",
            _ => "none",
        }
    }

    pub fn recency_label(&self) -> &'static str {
        match self.recency_code {
            4 => "<=30d",
            3 => "30d-3m",
            2 => "3m-6m",
            1 => "6m-12m",
            0 => "12m-18m",
            _ => "unknown",
        }
    }
}

pub fn pack_exposure(ltx: u64, last_block: u64, bal_gwei: u64, head_block: u64) -> u32 {
    let tier_code: u32 = if ltx >= 100 {
        3
    } else if ltx >= 10 {
        2
    } else {
        1
    };
    let txs16: u32 = ltx.min(65535) as u32;
    let b10: u32 = (bal_gwei / 1_000_000).min(1023) as u32;
    let age = head_block.saturating_sub(last_block);
    let rec: u32 = if age <= 30 * BLOCKS_PER_DAY {
        4
    } else if age <= 90 * BLOCKS_PER_DAY {
        3
    } else if age <= 180 * BLOCKS_PER_DAY {
        2
    } else if age <= 365 * BLOCKS_PER_DAY {
        1
    } else {
        0
    };
    (tier_code << 30) | (txs16 << 14) | (b10 << 4) | rec
}

pub fn unpack_exposure(v: u32) -> Exposure {
    Exposure {
        tier_code: ((v >> 30) & 0x3) as u8,
        lifetime_txs: ((v >> 14) & 0xffff) as u16,
        bal_milli_eth: ((v >> 4) & 0x3ff) as u16,
        recency_code: (v & 0xf) as u8,
    }
}

pub fn lookup_key(salt: &[u8], addr: &[u8; 20]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(salt.len() + 20);
    buf.extend_from_slice(salt);
    buf.extend_from_slice(addr);
    keccak256(&buf)
}

pub fn shard_id(key: &[u8; 32]) -> u16 {
    (((key[0] as u16) << 4) | ((key[1] as u16) >> 4)) & 0x0fff
}

// matches abi.encode(address, uint8, uint32, uint32) double-hashed leaf
pub fn compute_leaf(addr: &[u8; 20], tier: u8, exposure_data: u32, box_dna: u32) -> [u8; 32] {
    let mut abi = [0u8; 128];
    abi[12..32].copy_from_slice(addr);
    abi[63] = tier;
    abi[92..96].copy_from_slice(&exposure_data.to_be_bytes());
    abi[124..128].copy_from_slice(&box_dna.to_be_bytes());
    let inner = keccak256(&abi);
    keccak256(&inner)
}

// openzeppelin MerkleProof sorted pair hash
pub fn hash_pair(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 64];
    if a <= b {
        buf[..32].copy_from_slice(a);
        buf[32..].copy_from_slice(b);
    } else {
        buf[..32].copy_from_slice(b);
        buf[32..].copy_from_slice(a);
    }
    keccak256(&buf)
}

pub fn verify_proof(proof: &[[u8; 32]], root: &[u8; 32], leaf: &[u8; 32]) -> bool {
    let mut h = *leaf;
    for sib in proof {
        h = hash_pair(&h, sib);
    }
    &h == root
}

pub fn parse_hex<const N: usize>(s: &str) -> Result<[u8; N], String> {
    let hex = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if hex.len() != N * 2 {
        return Err(format!("expected {} hex chars, got {}", N * 2, hex.len()));
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = nib(bytes[i * 2])?;
        let lo = nib(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn nib(c: u8) -> Result<u8, String> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(format!("invalid hex byte: 0x{:02x}", c)),
    }
}
