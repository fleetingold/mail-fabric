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
use crate::quota::grant::{
    check_grant, init_grant, report_grant, role_lease_from_registry, show_grant, verify_grant,
    GrantCheckOptions, GrantCheckRequest,
};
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
        "grant-init" => Spec {
            required: &["grant-state-dir"],
            allowed: &["grant-state-dir", "realm", "now", "config", "mode"],
        },
        "grant-check" => Spec {
            required: &["grant-state-dir"],
            allowed: &[
                "grant-state-dir",
                "grant-id",
                "grant-limit",
                "grant-role",
                "registry-state-dir",
                "now",
                "dry-run",
                "lock-timeout-ms",
                "lock-stale-ms",
            ],
        },
        "grant-report" => Spec {
            required: &["grant-state-dir"],
            allowed: &["grant-state-dir", "now"],
        },
        "grant-show" => Spec {
            required: &["grant-state-dir"],
            allowed: &["grant-state-dir", "now"],
        },
        "grant-verify" => Spec {
            required: &["grant-state-dir"],
            allowed: &["grant-state-dir"],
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
        "  grant-init --grant-state-dir <dir> [--realm <realm>] [--now] [--config <file>]",
        "             [--mode off|observe|enforce]",
        "  grant-check --grant-state-dir <dir> [--grant-id <id>] [--grant-limit <n>]",
        "              [--grant-role <role>] [--registry-state-dir <dir>] [--now] [--dry-run]",
        "  grant-report|grant-show --grant-state-dir <dir> [--now <RFC3339>]",
        "  grant-verify --grant-state-dir <dir>",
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

fn load_grant_config_file(path: &str) -> Result<Value, QuotaError> {
    let raw = fs::read(path).map_err(|error| {
        policy(
            "grant_quota_config_invalid",
            format!("cannot read --config file: {error}"),
        )
    })?;
    serde_json::from_slice(&raw).map_err(|error| {
        policy(
            "grant_quota_config_invalid",
            format!("cannot parse --config file: {error}"),
        )
    })
}

fn parse_grant_limit(flags: &BTreeMap<String, Option<String>>) -> Result<Option<i64>, QuotaError> {
    let Some(value) = raw_flag(flags, "grant-limit") else {
        return Ok(None);
    };
    let parsed = value.parse::<i64>().map_err(|_| {
        policy(
            "grant_quota_invalid",
            "grant quota limit must be an integer in [1, 60000]",
        )
    })?;
    Ok(Some(parsed))
}

fn resolve_grant_lease(
    flags: &BTreeMap<String, Option<String>>,
    now: Option<&str>,
) -> Result<Option<crate::quota::grant::RoleLease>, QuotaError> {
    let role = raw_flag(flags, "grant-role");
    let registry = raw_flag(flags, "registry-state-dir");
    if role.is_some() != registry.is_some() {
        return Err(protocol(
            "invalid_grant_quota_request",
            "--grant-role and --registry-state-dir must be supplied together",
        ));
    }
    let Some(role) = role else {
        return Ok(None);
    };
    let registry = registry.expect("checked together");
    let now_value = now
        .map(str::to_string)
        .unwrap_or_else(crate::quota::now_timestamp);
    let (_, now_ms) = crate::quota::normalize_now(&now_value)?;
    role_lease_from_registry(registry, role, now_ms)
}

fn run_grant_operation(
    command: &str,
    flags: &BTreeMap<String, Option<String>>,
) -> Result<J, QuotaError> {
    let state_dir = required_flag(flags, "grant-state-dir")
        .map_err(|message| protocol("invalid_state_dir", message))?;
    let now = raw_flag(flags, "now").map(str::to_string);
    match command {
        "grant-init" => {
            let config = match raw_flag(flags, "config") {
                Some(path) => Some(load_grant_config_file(path)?),
                None => None,
            };
            init_grant(
                state_dir,
                raw_flag(flags, "realm").map(str::to_string),
                now,
                config.as_ref(),
                raw_flag(flags, "mode").map(str::to_string),
            )
        }
        "grant-check" => {
            let lease = resolve_grant_lease(flags, now.as_deref())?;
            check_grant(
                state_dir,
                &GrantCheckRequest {
                    grant_id: raw_flag(flags, "grant-id")
                        .filter(|value| !value.is_empty())
                        .map(str::to_string),
                    limit: parse_grant_limit(flags)?,
                    role_lease: lease,
                },
                &GrantCheckOptions {
                    now,
                    dry_run: flags.contains_key("dry-run"),
                    lock_timeout_ms: raw_flag(flags, "lock-timeout-ms")
                        .map(|value| {
                            value.parse::<i64>().map_err(|_| {
                                protocol(
                                    "invalid_grant_quota_request",
                                    "--lock-timeout-ms must be a non-negative integer",
                                )
                            })
                        })
                        .transpose()?,
                    lock_stale_ms: raw_flag(flags, "lock-stale-ms")
                        .map(|value| {
                            value.parse::<i64>().map_err(|_| {
                                protocol(
                                    "invalid_grant_quota_request",
                                    "--lock-stale-ms must be a non-negative integer",
                                )
                            })
                        })
                        .transpose()?,
                },
            )
        }
        "grant-report" => report_grant(state_dir, now),
        "grant-show" => show_grant(state_dir, now),
        "grant-verify" => verify_grant(state_dir),
        _ => Err(protocol(
            "unknown_op",
            format!("unknown grant quota op: {command}"),
        )),
    }
}

fn run_operation(
    command: &str,
    flags: &BTreeMap<String, Option<String>>,
) -> Result<J, QuotaError> {
    if command.starts_with("grant-") {
        return run_grant_operation(command, flags);
    }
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
