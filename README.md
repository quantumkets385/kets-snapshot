# kets-snapshot

Reference specification, deterministic test vectors, and zero-dependency verifiers (Rust, JavaScript, Solidity) for the Kets Ethereum mainnet eligibility snapshot at block `26,594,305`. The snapshot commits `2,973,247` active ECDSA-exposed EOAs into `4,096` hashed shards (~45 KB per lookup, no plaintext address list published) under a single OpenZeppelin-compatible Merkle root.

## Snapshot Summary

| Metric | Value |
| :--- | :--- |
| Snapshot block | `26,594,305` |
| Eligible EOAs | `2,973,247` (`low: 1,230,346`, `mid: 1,325,455`, `deep: 417,446`) |
| Eligibility rule | `lifetime_txs >= 3`, `balance >= 0.01 ETH`, active within 18 months |
| Shards | `4,096` hashed binary shards (`190,353,344` B total, `46,472` B avg) |
| Top tree | `262,160` B (`top-tree.bin`, depth 12) |
| Proof depth | `22` siblings (`10` shard + `12` top tree) |
| Eligibility root | `0xc9cffb28aef62725cf403bf7c25c70c1f2590d8fb0a7035e869b3dd1ca454fab` |

Full binary layouts, bitfields, and aggregate percentile tables are defined in `SPEC.md` and `manifest.json`.

## Verification

```sh
cargo test
cargo run -- verify-vector vectors/vectors.json
cargo run -- verify-local /path/to/shards-dir 0xd8da6bf26964af9d7eed9e03e53415d37aa96045
node --test js/verify.test.mjs
cd contracts && forge test --gas-report
```

## License

MIT.
