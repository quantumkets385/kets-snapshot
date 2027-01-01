# kets-snapshot

Deterministic, zero-plaintext Merkle snapshot committing `2,971,724` active ECDSA-exposed Ethereum EOAs at block `26,594,305` under root `0xde0234f242d3db1a6de26efe1e04c99768ecff63017a7342b3d1dc8288d6dbc0`. Independently verifiable in Rust, JavaScript, and Solidity with zero external dependencies.

Reference specification, deterministic test vectors, and zero-dependency verifiers (Rust, JavaScript, Solidity) for the Kets Ethereum mainnet eligibility snapshot at block `26,594,305`. The snapshot commits `2,971,724` active ECDSA-exposed user EOAs (zero contracts; public exchange/custody/miner/MEV labels and `lifetime_txs >= 50,000` automated accounts excluded) into `4,096` hashed shards (~45 KB per lookup, no plaintext address list published) under a single OpenZeppelin-compatible Merkle root.

## Snapshot Summary

| Metric | Value |
| :--- | :--- |
| Snapshot block | `26,594,305` |
| Eligible EOAs | `2,971,724` (`low: 1,230,345`, `mid: 1,325,446`, `deep: 415,933`) |
| Eligibility rule | `3 <= lifetime_txs < 50,000`, `balance >= 0.01 ETH`, active within 18 months, zero contracts, public CEX/bot labels excluded |
| Shards | `4,096` hashed binary shards (`190,255,872` B total, `46,449` B avg) |
| Top tree | `262,160` B (`top-tree.bin`, depth 12) |
| Proof depth | `22` siblings (`10` shard + `12` top tree) |
| Eligibility root | `0xde0234f242d3db1a6de26efe1e04c99768ecff63017a7342b3d1dc8288d6dbc0` |
| IPFS CIDv1 | `bafybeig5eusd565nptlzzcarakk3cyt5oxsmq7nakc7pzn357uh56f37xa` |

Full binary layouts, bitfields, and aggregate percentile tables are defined in `SPEC.md` and `manifest.json`.

## Verification

```sh
cargo test
cargo run -- verify-vector vectors/vectors.json
cargo run -- verify-local /path/to/shards-dir 0xd8da6bf26964af9d7eed9e03e53415d37aa96045
node --test js/verify.test.mjs
cd contracts && forge test --gas-report
```

## Security & AI Audit Checklist

Point your local AI (Claude, GPT, Cursor) or run the three independent reference verifiers (Rust, JavaScript, Solidity) to confirm:

- **Single immutable Merkle root**: `0xde0234f242d3db1a6de26efe1e04c99768ecff63017a7342b3d1dc8288d6dbc0` matches the `eligibilityRoot` committed in the Kets Ethereum contract.
- **Zero plaintext address dump**: Only `4,096` hashed binary shards are published (no raw address list leaked).
- **Exact leaf formula**: `keccak256(bytes.concat(keccak256(abi.encode(addr, tier, exposureData, boxDNA))))` verified with 22 sorted-pair siblings.
- **Zero wallet or private key interaction**: Pure offline mathematical verification with zero outbound calls.

Star this repo to track Kets Ethereum post-quantum snapshots and verification releases.

## License

MIT.
