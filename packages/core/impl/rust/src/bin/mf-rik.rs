// Rust RIK offline bundle CLI entry point. It operates only on a local
// `--state-dir`, trust file and bundle file; it never reads mailbox, DSH,
// credential or production state.

use std::process;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    process::exit(mf_broker::rik_cli::run_cli(&args));
}
