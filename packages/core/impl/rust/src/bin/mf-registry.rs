// Rust registry management CLI entry point. Mirrors
// `packages/core/impl/{node,go}`: it operates only on a local `--state-dir` and
// never reads mailbox, DSH, credential or production state.

use std::process;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    process::exit(mf_broker::registry::run_cli(&args));
}
