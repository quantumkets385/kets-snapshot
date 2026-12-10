pub mod keccak;
pub mod merkle;
pub mod shard;

use merkle::{compute_leaf, lookup_key, parse_hex, shard_id, unpack_exposure, verify_proof};

// minimal parser for vectors/vectors.json without external json crates
pub fn verify_vectors_json(src: &str) -> Result<usize, String> {
    let mut checked = 0usize;

    let root = parse_hex::<32>(&shard::extract_json_str(src, "eligibility_root")?)?;
    let salt = shard::extract_json_str(src, "salt")?;

    // verify keccak_cases block
    if let Some(kc) = slice_array(src, "keccak_cases") {
        for obj in split_objects(kc) {
            let input = shard::extract_json_str(obj, "input_utf8")?;
            let expected = parse_hex::<32>(&shard::extract_json_str(obj, "keccak256")?)?;
            let got = keccak::keccak256(input.as_bytes());
            if got != expected {
                return Err(format!("keccak mismatch for input {:?}", input));
            }
            checked += 1;
        }
    }

    // verify sample_eligible block
    if let Some(el) = slice_object(src, "sample_eligible") {
        let addr = parse_hex::<20>(&shard::extract_json_str(el, "address")?)?;
        let exp_lk = parse_hex::<32>(&shard::extract_json_str(el, "lookup_key")?)?;
        let exp_shard = shard::extract_json_str(el, "shard_id")?;
        let tier = extract_json_u64(el, "tier")? as u8;
        let exp_data = extract_json_u64(el, "exposure_data")? as u32;
        let box_dna = extract_json_u64(el, "box_dna")? as u32;
        let exp_leaf = parse_hex::<32>(&shard::extract_json_str(el, "leaf")?)?;
        let proof = extract_hex32_array(el, "proof")?;

        let lk = lookup_key(salt.as_bytes(), &addr);
        if lk != exp_lk {
            return Err("sample lookup_key mismatch".to_string());
        }
        let sid_hex = format!("{:03x}", shard_id(&lk));
        if sid_hex != exp_shard {
            return Err(format!(
                "sample shard_id mismatch: {} vs {}",
                sid_hex, exp_shard
            ));
        }
        let leaf = compute_leaf(&addr, tier, exp_data, box_dna);
        if leaf != exp_leaf {
            return Err("sample leaf mismatch".to_string());
        }
        if !verify_proof(&proof, &root, &leaf) {
            return Err("sample merkle proof failed".to_string());
        }

        let unpacked = unpack_exposure(exp_data);
        let exp_tier_name = shard::extract_json_str(el, "exposure_tier")?;
        let exp_ltx = extract_json_u64(el, "lifetime_txs")? as u16;
        if unpacked.tier_name() != exp_tier_name || unpacked.lifetime_txs != exp_ltx {
            return Err("sample exposure_data unpack mismatch".to_string());
        }
        checked += 1;
    }

    // verify negative_cases block
    if let Some(nc) = slice_array(src, "negative_cases") {
        for obj in split_objects(nc) {
            let name = shard::extract_json_str(obj, "name")?;
            let addr = parse_hex::<20>(&shard::extract_json_str(obj, "address")?)?;
            let tier = extract_json_u64(obj, "tier")? as u8;
            let exp_data = extract_json_u64(obj, "exposure_data")? as u32;
            let box_dna = extract_json_u64(obj, "box_dna")? as u32;
            let proof = extract_hex32_array(obj, "proof")?;
            let leaf = compute_leaf(&addr, tier, exp_data, box_dna);
            if verify_proof(&proof, &root, &leaf) {
                return Err(format!("negative case unexpectedly verified: {}", name));
            }
            checked += 1;
        }
    }

    if checked == 0 {
        return Err("no vectors found".to_string());
    }
    Ok(checked)
}

fn slice_delimited<'a>(src: &'a str, key: &str, open: u8, close: u8) -> Option<&'a str> {
    let pat = format!("\"{}\"", key);
    let idx = src.find(&pat)? + pat.len();
    let rest = &src[idx..];
    let pos = rest.find(open as char)?;
    let bytes = rest.as_bytes();
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    for i in pos..bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        if b == b'"' {
            in_str = true;
        } else if b == open {
            depth += 1;
        } else if b == close {
            depth -= 1;
            if depth == 0 {
                return Some(&rest[pos..=i]);
            }
        }
    }
    None
}

fn slice_array<'a>(src: &'a str, key: &str) -> Option<&'a str> {
    slice_delimited(src, key, b'[', b']')
}

fn slice_object<'a>(src: &'a str, key: &str) -> Option<&'a str> {
    slice_delimited(src, key, b'{', b'}')
}

fn split_objects(arr: &str) -> Vec<&str> {
    let bytes = arr.as_bytes();
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut start = None;
    let mut in_str = false;
    let mut esc = false;
    for i in 0..bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' => {
                if depth == 0 {
                    start = Some(i);
                }
                depth += 1;
            }
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    if let Some(s) = start.take() {
                        out.push(&arr[s..=i]);
                    }
                }
            }
            _ => {}
        }
    }
    out
}

fn extract_json_u64(src: &str, key: &str) -> Result<u64, String> {
    let pat = format!("\"{}\"", key);
    let start = src
        .find(&pat)
        .ok_or_else(|| format!("missing json int key: {}", key))?
        + pat.len();
    let rest = &src[start..];
    let colon = rest.find(':').ok_or("malformed json separator")?;
    let after = rest[colon + 1..].trim_start();
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits
        .parse::<u64>()
        .map_err(|e| format!("invalid u64 for {}: {}", key, e))
}

fn extract_hex32_array(src: &str, key: &str) -> Result<Vec<[u8; 32]>, String> {
    let arr = slice_array(src, key).ok_or_else(|| format!("missing array: {}", key))?;
    let mut out = Vec::new();
    let bytes = arr.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let start = i + 1;
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                i += 1;
            }
            let s = &arr[start..i];
            out.push(parse_hex::<32>(s)?);
        }
        i += 1;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keccak::keccak256;
    use crate::merkle::{hash_pair, pack_exposure, to_hex, DEFAULT_SALT};
    use crate::shard::{
        lookup_in_buffers, parse_shard, parse_top_tree, SHARD_COUNT, TOP_NODE_COUNT,
    };

    const ROOT_HEX: &str = "0xc9cffb28aef62725cf403bf7c25c70c1f2590d8fb0a7035e869b3dd1ca454fab";
    const SAMPLE_ADDR: &str = "0xd8da6bf26964af9d7eed9e03e53415d37aa96045";
    const SAMPLE_LK: &str = "0xd04709d42213c1d59f12aea86372bbe6f11e5681b86c10baaf26c0f1cdad2e7d";
    const SAMPLE_LEAF: &str = "0x30c8ebbcbfcb2da909bf692f885e9800a2afbb2049b990b9162b0d267c83163d";
    const SAMPLE_EXPOSURE: u32 = 3319201780;

    const SAMPLE_PROOF: [&str; 22] = [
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
        "0x20b48356f9aae70eaab3a2e61b2f4d290e6bb0fe49b3a72714bb9b03ae3640c6",
        "0x96990dbc3e67971e2d30cdbc67a3cd59049f5d1461e88550282b759f035f2ad1",
        "0x2fafe9c6b8bb9222525643ed1c7d9347c52860a663f619ab0f64fc8ea990e594",
        "0xa47b446dea5f7230623336136eefb477ecfda431d778333992aa8979dadd88db",
        "0x5a72d5726ea1caec36ed8c9c664d24d8a31249cd17c6b04292cd0d72ec780062",
        "0x8ca5fc1a5e1dc2deea6eb3ba184ea753852a1643049589dfa3223d26217b7030",
        "0xc4f5b739fb640613eaff524ecfc9e6891dc62b3d77d9bb8e3edbc28b447b1d53",
        "0xcdfc5c1434b01762c802b0eb711249f105e4398a9fe03b391bd61e6c49cf6186",
        "0xa0baebd5638d0f9c01e8dc1ffb2d32868f3896a993886f771c695af5446b34b8",
        "0xc13d72368f14acf0236a6fb7004dfc61396533a5c9d3d9756ca4e67be5ca183b",
        "0x2fa79c926ea08472e102a861185baa92a86f21c56df7b616498c2774838e260a",
        "0xf8e4e16e8835a623cdf2e50a2ffb2ff9503e86a19b797624a15a04768b5f8a69",
    ];

    #[test]
    fn keccak_known_vectors() {
        assert_eq!(
            to_hex(&keccak256(b"")),
            "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
        assert_eq!(
            to_hex(&keccak256(b"abc")),
            "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        );
        // exact 135-byte boundary exercises merged 0x01 ^ 0x80 = 0x81 pad
        let m135 = [0x61u8; 135];
        let d135 = keccak256(&m135);
        assert_ne!(d135, [0u8; 32]);
    }

    #[test]
    fn sample_lookup_and_proof_verify() {
        let addr = parse_hex::<20>(SAMPLE_ADDR).unwrap();
        let lk = lookup_key(DEFAULT_SALT.as_bytes(), &addr);
        assert_eq!(to_hex(&lk), SAMPLE_LK);
        assert_eq!(shard_id(&lk), 0xd04);

        let leaf = compute_leaf(&addr, 1, SAMPLE_EXPOSURE, 0);
        assert_eq!(to_hex(&leaf), SAMPLE_LEAF);

        let root = parse_hex::<32>(ROOT_HEX).unwrap();
        let proof: Vec<[u8; 32]> = SAMPLE_PROOF
            .iter()
            .map(|h| parse_hex::<32>(h).unwrap())
            .collect();
        assert!(verify_proof(&proof, &root, &leaf));

        let ex = unpack_exposure(SAMPLE_EXPOSURE);
        assert_eq!(ex.tier_name(), "deep");
        assert_eq!(ex.lifetime_txs, 5979);
        assert_eq!(ex.bal_milli_eth, 1023);
        assert_eq!(ex.recency_label(), "<=30d");
        assert_eq!(
            pack_exposure(5979, 26_576_057, 5_836_646_707, 26_594_305),
            SAMPLE_EXPOSURE
        );
    }

    #[test]
    fn tampered_inputs_fail_proof() {
        let addr = parse_hex::<20>(SAMPLE_ADDR).unwrap();
        let root = parse_hex::<32>(ROOT_HEX).unwrap();
        let proof: Vec<[u8; 32]> = SAMPLE_PROOF
            .iter()
            .map(|h| parse_hex::<32>(h).unwrap())
            .collect();

        // flip one bit in address
        let mut bad_addr = addr;
        bad_addr[19] ^= 1;
        let bad_leaf = compute_leaf(&bad_addr, 1, SAMPLE_EXPOSURE, 0);
        assert!(!verify_proof(&proof, &root, &bad_leaf));

        // flip tier 1 -> 2
        let bad_tier = compute_leaf(&addr, 2, SAMPLE_EXPOSURE, 0);
        assert!(!verify_proof(&proof, &root, &bad_tier));

        // flip exposure_data LSB
        let bad_exp = compute_leaf(&addr, 1, SAMPLE_EXPOSURE ^ 1, 0);
        assert!(!verify_proof(&proof, &root, &bad_exp));

        // flip box_dna
        let bad_dna = compute_leaf(&addr, 1, SAMPLE_EXPOSURE, 1);
        assert!(!verify_proof(&proof, &root, &bad_dna));

        // flip one bit in sibling 0
        let leaf = compute_leaf(&addr, 1, SAMPLE_EXPOSURE, 0);
        let mut bad_proof = proof.clone();
        bad_proof[0][0] ^= 0x80;
        assert!(!verify_proof(&bad_proof, &root, &leaf));
    }

    #[test]
    fn synthetic_shard_and_top_tree_roundtrip() {
        let addr_a = parse_hex::<20>("0x1111111111111111111111111111111111111111").unwrap();
        let addr_b = parse_hex::<20>("0x2222222222222222222222222222222222222222").unwrap();
        let lk_a = lookup_key(DEFAULT_SALT.as_bytes(), &addr_a);
        let sid_a = shard_id(&lk_a) as usize;
        let exp_a = pack_exposure(42, 26_500_000, 250_000_000, 26_594_305);
        let leaf_a = compute_leaf(&addr_a, 1, exp_a, 0);

        // build a 3-entry shard where addr_a sits among two synthetic neighbors
        let mut recs: Vec<([u8; 16], [u8; 32], u8, u32, u32)> = vec![
            ([0x00u8; 16], keccak256(b"pad0"), 1, 0, 0),
            (lk_a[..16].try_into().unwrap(), leaf_a, 1, exp_a, 0),
            ([0xffu8; 16], keccak256(b"pad2"), 1, 0, 0),
        ];
        recs.sort_by_key(|r| r.0);

        let cnt = recs.len() as u32;
        let mut sbuf = Vec::new();
        sbuf.extend_from_slice(b"KSHD");
        sbuf.extend_from_slice(&1u32.to_le_bytes());
        sbuf.extend_from_slice(&cnt.to_le_bytes());
        sbuf.extend_from_slice(&0u32.to_le_bytes());
        for (i, r) in recs.iter().enumerate() {
            sbuf.extend_from_slice(&r.0);
            sbuf.extend_from_slice(&(i as u32).to_le_bytes());
            sbuf.push(r.2);
            sbuf.extend_from_slice(&[0u8; 3]);
            sbuf.extend_from_slice(&r.3.to_le_bytes());
            sbuf.extend_from_slice(&r.4.to_le_bytes());
        }
        for r in &recs {
            sbuf.extend_from_slice(&r.1);
        }

        let parsed_shard = parse_shard(&sbuf).unwrap();
        let p01 = hash_pair(&recs[0].1, &recs[1].1);
        let sroot = hash_pair(&p01, &recs[2].1);

        let mut nodes = vec![[0u8; 32]; TOP_NODE_COUNT];
        nodes[sid_a] = sroot;
        let mut level_off = 0usize;
        let mut level_len = SHARD_COUNT;
        while level_len > 1 {
            let next_off = level_off + level_len;
            let next_len = level_len / 2;
            for i in 0..next_len {
                nodes[next_off + i] =
                    hash_pair(&nodes[level_off + i * 2], &nodes[level_off + i * 2 + 1]);
            }
            level_off = next_off;
            level_len = next_len;
        }
        let root = nodes[TOP_NODE_COUNT - 1];

        let mut tbuf = Vec::with_capacity(16 + 32 + TOP_NODE_COUNT * 32);
        tbuf.extend_from_slice(b"KETS");
        tbuf.extend_from_slice(&1u32.to_le_bytes());
        tbuf.extend_from_slice(&(SHARD_COUNT as u32).to_le_bytes());
        tbuf.extend_from_slice(&0u32.to_le_bytes());
        tbuf.extend_from_slice(&root);
        for n in &nodes {
            tbuf.extend_from_slice(n);
        }
        let parsed_top = parse_top_tree(&tbuf).unwrap();

        let hit = lookup_in_buffers(&addr_a, DEFAULT_SALT.as_bytes(), &parsed_shard, &parsed_top)
            .unwrap()
            .expect("expected eligible hit");
        assert!(hit.eligible);
        assert_eq!(hit.exposure.lifetime_txs, 42);
        assert_eq!(hit.exposure.tier_name(), "mid");

        let miss = lookup_in_buffers(&addr_b, DEFAULT_SALT.as_bytes(), &parsed_shard, &parsed_top)
            .unwrap();
        assert!(miss.is_none());
    }
}
