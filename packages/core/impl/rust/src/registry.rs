// Local realm registry (Rust): role/principal/topic bindings, leases,
// epochs/fence, cross-realm grants, tombstones and audit. Mirrors the Node/Go
// management store; it is internal management state, not the mf/0 wire protocol.
//
// WIP: implementation lands in the following commits.

use std::process;

pub const REGISTRY_FORMAT: &str = "mf-registry/1";
pub const REGISTRY_FILE: &str = "registry.json";

pub fn run_cli(args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        Some("--help") | Some("-h") | None => {
            eprintln!("mf-registry (rust)");
            3
        }
        Some("--version") => {
            println!("0.1.0-alpha.1");
            0
        }
        Some(_) => {
            eprintln!("registry store is not implemented yet");
            process::exit(3);
        }
    }
}
