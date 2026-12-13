// Rust RIK offline grant/revoke bundle CLI (import/export).
//
// WIP scaffold: this module is the entry point for the offline RIK-signed
// grant/revoke bundle path. It operates only on local files (a `--state-dir`
// peer-grant store, a trust file, a bundle file and an explicit RIK seed for
// signing exports). It never touches the mf/0 wire, the mailbox, DSH state or
// production paths.
//
// Commands (implemented in the completion commit):
//   grant-export | grant-import | revoke-export | revoke-import

use std::io::Write;

pub const BUNDLE_FORMAT: &str = "mf-rik-bundle/1";
pub const BUNDLE_FILE: &str = "rik-bundle.json";
pub const AUDIT_FILE: &str = "peer-grants-audit.jsonl";

pub fn run_cli(_args: &[String]) -> i32 {
    let mut stderr = std::io::stderr();
    let _ = writeln!(
        stderr,
        "mf-rik (rust) is a work in progress; grant/revoke export/import are not implemented yet"
    );
    3
}
