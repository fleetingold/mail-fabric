// Rust local quota/rate-limit CLI entry point. Mirrors
// `packages/core/impl/{node,go}`: it operates only on a local `--state-dir` and
// never reads mailbox, DSH, credential, registry or production state.

use std::process;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    process::exit(mf_broker::quota::run_cli(&args));
}
