// Local quota/rate-limit CLI (Rust). Mirrors
// `packages/core/impl/{node,go}` and operates only on a local `--state-dir`; it
// never reads mailbox, DSH, credential, registry or production state.
//
// Exit codes:
//   0  the operation completed; `check` also returns 0 for a clean reject
//      (inspect `allowed` and `code` in the JSON line);
//   2  quota state/config was unavailable or invalid (fail-closed);
//   3  CLI usage error.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;

use serde_json::Value;

use crate::quota::check::{check_quota, init_quota, report_quota, show_quota, verify_quota};
use crate::quota::{
    policy, protocol, QuotaError, DEFAULT_LOCK_TIMEOUT_MS,
};
use crate::registry::json::J;

const BOOL_FLAGS: [&str; 1] = ["dry-run"];

struct Spec {
    required: &'static [&'static str],
    allowed: &'static [&'static str],
}

fn spec(command: &str) -> Option<Spec> {
    let spec = match command {
        "init" => Spec {
            required: &["state-dir"],
            allowed: &["state-dir", "realm", "now", "config"],
        },
        "check" => Spec {
            required: &["state-dir"],
            allowed: &[
                "state-dir",
                "now",
                "dry-run",
                "peer",
                "realm",
                "role",
                "topic",
                "principal",
            ],
        },
        "report" => Spec {
            required: &["state-dir"],
            allowed: &["state-dir", "now"],
        },
        "show" => Spec {
            required: &["state-dir"],
            allowed: &["state-dir", "now"],
        },
        "verify" => Spec {
            required: &["state-dir"],
            allowed: &["state-dir"],
        },
        _ => return None,
    };
    Some(spec)
}

enum Parsed {
    Help,
    Version,
    Error(String),
    Ok {
        command: Option<String>,
        flags: BTreeMap<String, Option<String>>,
    },
}

fn parse_args(args: &[String]) -> Parsed {
    let mut flags: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut positional: Vec<String> = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--help" || arg == "-h" {
            return Parsed::Help;
        }
        if arg == "--version" {
            return Parsed::Version;
        }
        if !arg.starts_with("--") {
            positional.push(arg.clone());
            if positional.len() > 1 {
                return Parsed::Error(format!("unexpected argument: {arg}"));
            }
            index += 1;
            continue;
        }
        let name = &arg[2..];
        if name.is_empty() {
            return Parsed::Error("empty flag name".to_string());
        }
        if flags.contains_key(name) {
            return Parsed::Error(format!("duplicate flag: --{name}"));
        }
        if BOOL_FLAGS.contains(&name) {
            flags.insert(name.to_string(), None);
            index += 1;
            continue;
        }
        let Some(value) = args.get(index + 1) else {
            return Parsed::Error(format!("missing value for --{name}"));
        };
        if value.starts_with("--") && value.len() > 2 {
            return Parsed::Error(format!("missing value for --{name}"));
        }
        flags.insert(name.to_string(), Some(value.clone()));
        index += 2;
    }
    Parsed::Ok {
        command: positional.into_iter().next(),
        flags,
    }
}

fn raw_flag<'a>(
    flags: &'a BTreeMap<String, Option<String>>,
    name: &str,
) -> Option<&'a str> {
    flags.get(name).and_then(|value| value.as_deref())
}

fn required_flag<'a>(
    flags: &'a BTreeMap<String, Option<String>>,
    name: &str,
) -> Result<&'a str, String> {
    match raw_flag(flags, name) {
        Some(value) if !value.is_empty() => Ok(value),
        _ => Err(format!("missing required flag: --{name}")),
    }
}

fn usage() {
    let lines = [
        "mf-quota (rust)",
        "  init --state-dir <dir> [--realm <realm>] [--now <RFC3339>] [--config <file>]",
        "  check --state-dir <dir> [--peer <v>] [--realm <v>] [--role <v>] [--topic <v>]",
        "        [--principal <v>] [--now <RFC3339>] [--dry-run]",
        "  report|show --state-dir <dir> [--now <RFC3339>]",
        "  verify --state-dir <dir>",
        "  --version",
        "",
        "  dimensions: peer, realm, role, topic, principal",
        &format!("  default lock timeout: {DEFAULT_LOCK_TIMEOUT_MS} ms"),
    ];
    let mut stderr = std::io::stderr();
    for (index, line) in lines.iter().enumerate() {
        if index > 0 {
            let _ = writeln!(stderr);
        }
        let _ = write!(stderr, "{line}");
    }
    let _ = writeln!(stderr);
}

fn load_config_file(path: &str) -> Result<Value, QuotaError> {
    let raw = fs::read(path).map_err(|error| {
        policy(
            "quota_config_invalid",
            format!("cannot read --config file: {error}"),
        )
    })?;
    serde_json::from_slice(&raw).map_err(|error| {
        policy(
            "quota_config_invalid",
            format!("cannot parse --config file: {error}"),
        )
    })
}

fn request_from_flags(flags: &BTreeMap<String, Option<String>>) -> crate::quota::Request {
    let value = |name: &str| {
        raw_flag(flags, name)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
    };
    crate::quota::Request {
        peer: value("peer"),
        realm: value("realm"),
        role: value("role"),
        topic: value("topic"),
        principal: value("principal"),
    }
}

fn run_operation(
    command: &str,
    flags: &BTreeMap<String, Option<String>>,
) -> Result<J, QuotaError> {
    let state_dir = required_flag(flags, "state-dir")
        .map_err(|message| protocol("invalid_state_dir", message))?;
    let now = raw_flag(flags, "now").map(str::to_string);
    match command {
        "init" => {
            let config = match raw_flag(flags, "config") {
                Some(path) => Some(load_config_file(path)?),
                None => None,
            };
            init_quota(
                state_dir,
                raw_flag(flags, "realm").map(str::to_string),
                now,
                config,
            )
        }
        "check" => check_quota(
            state_dir,
            request_from_flags(flags),
            crate::quota::CheckOptions {
                now,
                dry_run: flags.contains_key("dry-run"),
                ..Default::default()
            },
        ),
        "report" => report_quota(state_dir, now),
        "show" => show_quota(state_dir, now),
        "verify" => verify_quota(state_dir),
        _ => Err(protocol(
            "unknown_op",
            format!("unknown quota op: {command}"),
        )),
    }
}

fn print_result(result: Result<J, QuotaError>) -> i32 {
    match result {
        Ok(value) => {
            println!("{}", value.compact());
            0
        }
        Err(error) => {
            println!("{}", error.to_cli_json().compact());
            2
        }
    }
}

pub fn run_cli(args: &[String]) -> i32 {
    let parsed = parse_args(args);
    let (command, flags) = match parsed {
        Parsed::Help => {
            usage();
            return 0;
        }
        Parsed::Version => {
            println!("mf-quota 0.1.0");
            return 0;
        }
        Parsed::Error(message) => {
            eprintln!("{message}");
            usage();
            return 3;
        }
        Parsed::Ok { command, flags } => (command, flags),
    };
    let Some(command) = command else {
        eprintln!("missing command");
        usage();
        return 3;
    };
    let Some(spec) = spec(&command) else {
        eprintln!("unknown command: {command}");
        usage();
        return 3;
    };
    for name in flags.keys() {
        if !spec.allowed.contains(&name.as_str()) {
            eprintln!("unknown flag for {command}: --{name}");
            usage();
            return 3;
        }
    }
    for name in spec.required {
        if raw_flag(&flags, name).is_none_or(str::is_empty) {
            eprintln!("{command} requires --{name}");
            usage();
            return 3;
        }
    }
    print_result(run_operation(&command, &flags))
}
