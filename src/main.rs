use std::env;
use std::fs;
use std::path::Path;
use std::process;

use kets_snapshot::merkle::to_hex;
use kets_snapshot::shard::lookup_local;
use kets_snapshot::verify_vectors_json;

fn usage() -> ! {
    eprintln!("usage:");
    eprintln!("  kets-snapshot verify-vector [vectors/vectors.json]");
    eprintln!("  kets-snapshot verify-local <shards_dir> <0x_address>");
    process::exit(2);
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        usage();
    }

    match args[1].as_str() {
        "verify-vector" => {
            let path = args
                .get(2)
                .map(|s| s.as_str())
                .unwrap_or("vectors/vectors.json");
            let raw = match fs::read_to_string(path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: cannot read {}: {}", path, e);
                    process::exit(1);
                }
            };
            match verify_vectors_json(&raw) {
                Ok(n) => println!("OK: verified {} vector checks from {}", n, path),
                Err(e) => {
                    eprintln!("error: {}", e);
                    process::exit(1);
                }
            }
        }
        "verify-local" => {
            if args.len() < 4 {
                usage();
            }
            let dir = Path::new(&args[2]);
            let addr = &args[3];
            match lookup_local(dir, addr) {
                Ok(Some(res)) if res.eligible => {
                    println!("OK");
                    println!("shard_id       : {:03x}", res.shard_id);
                    println!("lookup_key     : {}", to_hex(&res.lookup_key));
                    println!("tier           : {}", res.tier);
                    println!(
                        "exposure       : tier={} lifetime_txs={} bal_min_eth={:.3} recency={}",
                        res.exposure.tier_name(),
                        res.exposure.lifetime_txs,
                        res.exposure.bal_milli_eth as f64 / 1000.0,
                        res.exposure.recency_label()
                    );
                    println!("leaf           : {}", to_hex(&res.leaf));
                    println!("proof_depth    : {}", res.proof.len());
                    println!("root           : {}", to_hex(&res.root));
                }
                Ok(Some(_)) => {
                    eprintln!("error: proof verification failed");
                    process::exit(1);
                }
                Ok(None) => {
                    println!("NOT_ELIGIBLE");
                    process::exit(2);
                }
                Err(e) => {
                    eprintln!("error: {}", e);
                    process::exit(1);
                }
            }
        }
        _ => usage(),
    }
}
