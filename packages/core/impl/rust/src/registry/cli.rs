// Registry management CLI (Rust). Mirrors
// `packages/core/impl/{node,go}`: it operates only on a local `--state-dir` and
// never reads mailbox, DSH, credential or production state.

use std::collections::BTreeMap;
use std::io::Write;

use crate::registry::json::{normalize_timestamp, J};
use crate::registry::{
    init_registry, is_valid_topic, now_timestamp, run_registry_op, Params, RegistryError,
};

const INT_FLAGS: [&str; 4] = ["expected-epoch", "role-epoch", "ttl-ms", "limit"];
const BOOL_FLAGS: [&str; 3] = ["dry-run", "apply", "all"];

struct Spec {
    required: &'static [&'static str],
    allowed: &'static [&'static str],
}

fn spec(command: &str) -> Option<Spec> {
    let spec = match command {
        "init" => Spec {
            required: &["state-dir", "realm"],
            allowed: &["state-dir", "realm", "now"],
        },
        "show" => Spec {
            required: &["state-dir"],
            allowed: &["state-dir", "now"],
        },
        "verify" => Spec {
            required: &["state-dir"],
            allowed: &["state-dir", "now"],
        },
        "role-list" => Spec {
            required: &["state-dir"],
            allowed: &["state-dir", "now"],
        },
        "role-get" => Spec {
            required: &["state-dir", "role"],
            allowed: &["state-dir", "role", "now"],
        },
        "lease-claim" => Spec {
            required: &["state-dir", "role", "holder", "expected-epoch"],
            allowed: &[
                "state-dir",
                "role",
                "holder",
                "expected-epoch",
                "ttl-ms",
                "topics",
                "handover",
                "lease-id",
                "now",
                "dry-run",
            ],
        },
        "lease-renew" => Spec {
            required: &["state-dir", "role", "lease-id", "role-epoch"],
            allowed: &[
                "state-dir",
                "role",
                "lease-id",
                "role-epoch",
                "ttl-ms",
                "now",
                "dry-run",
            ],
        },
        "lease-release" => Spec {
            required: &["state-dir", "role", "lease-id", "role-epoch"],
            allowed: &[
                "state-dir",
                "role",
                "lease-id",
                "role-epoch",
                "now",
                "dry-run",
            ],
        },
        "lease-transfer" => Spec {
            required: &["state-dir", "role", "lease-id", "role-epoch", "holder"],
            allowed: &[
                "state-dir",
                "role",
                "lease-id",
                "role-epoch",
                "holder",
                "ttl-ms",
                "now",
                "dry-run",
            ],
        },
        "lease-revoke" => Spec {
            required: &["state-dir", "role", "lease-id"],
            allowed: &[
                "state-dir",
                "role",
                "lease-id",
                "role-epoch",
                "now",
                "dry-run",
            ],
        },
        "grant-create" => Spec {
            required: &[
                "state-dir",
                "from-realm",
                "to-realm",
                "from-role",
                "to-role",
                "topics",
                "valid-from",
                "valid-until",
            ],
            allowed: &[
                "state-dir",
                "from-realm",
                "to-realm",
                "from-role",
                "to-role",
                "topics",
                "valid-from",
                "valid-until",
                "grant-id",
                "now",
                "dry-run",
            ],
        },
        "grant-revoke" => Spec {
            required: &["state-dir", "grant-id"],
            allowed: &["state-dir", "grant-id", "now", "dry-run"],
        },
        "grant-list" => Spec {
            required: &["state-dir"],
            allowed: &["state-dir", "now", "all"],
        },
        "grant-check" => Spec {
            required: &["state-dir", "grant-id", "to-realm", "to-role", "topic"],
            allowed: &[
                "state-dir",
                "grant-id",
                "to-realm",
                "to-role",
                "topic",
                "now",
            ],
        },
        "report" => Spec {
            required: &["state-dir"],
            allowed: &["state-dir", "now"],
        },
        "maintain" => Spec {
            required: &["state-dir"],
            allowed: &["state-dir", "now", "apply", "dry-run"],
        },
        "audit" => Spec {
            required: &["state-dir"],
            allowed: &["state-dir", "now", "limit"],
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

fn to_params(command: &str, flags: &BTreeMap<String, Option<String>>) -> Result<Params, RegistryError> {
    let Some(spec) = spec(command) else {
        return Err(RegistryError::new(
            "E_UNSUPPORTED",
            format!("unsupported registry operation: {command}"),
        ));
    };
    for name in flags.keys() {
        if !spec.allowed.contains(&name.as_str()) {
            return Err(RegistryError::new(
                "E_PROTO",
                format!("unknown flag for {command}: --{name}"),
            )
            .with_reason("unknown_flag"));
        }
    }
    for name in spec.required {
        let missing = match flags.get(*name) {
            None => true,
            Some(None) => true,
            Some(Some(value)) => value.is_empty(),
        };
        if missing {
            return Err(RegistryError::new(
                "E_PROTO",
                format!("{command} requires --{name}"),
            )
            .with_reason("missing_flag"));
        }
    }
    let mut params = Params::default();
    for (name, raw) in flags {
        if name == "state-dir" || name == "realm" {
            continue;
        }
        if BOOL_FLAGS.contains(&name.as_str()) {
            match name.as_str() {
                "dry-run" => params.dry_run = true,
                "apply" => params.apply = true,
                "all" => params.all = true,
                _ => {}
            }
            continue;
        }
        let Some(raw) = raw else {
            continue;
        };
        if INT_FLAGS.contains(&name.as_str()) {
            if !is_integer_text(raw) {
                return Err(RegistryError::new(
                    "E_PROTO",
                    format!("--{name} must be an integer"),
                )
                .with_reason("invalid_integer"));
            }
            let number = raw.parse::<i64>().unwrap_or(if raw.starts_with('-') {
                i64::MIN
            } else {
                i64::MAX
            });
            match name.as_str() {
                "expected-epoch" => params.expected_epoch = Some(number),
                "role-epoch" => params.role_epoch = Some(number),
                "ttl-ms" => params.ttl_ms = Some(number),
                "limit" => params.limit = Some(number),
                _ => {}
            }
            continue;
        }
        if name == "topics" {
            let topics: Vec<String> = raw
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(str::to_string)
                .collect();
            if topics.is_empty() {
                return Err(RegistryError::new(
                    "E_PROTO",
                    "--topics requires at least one topic",
                )
                .with_reason("invalid_topics"));
            }
            for topic in &topics {
                if !is_valid_topic(topic) {
                    return Err(RegistryError::new(
                        "E_PROTO",
                        "--topics contains an invalid topic",
                    )
                    .with_reason("invalid_topic"));
                }
            }
            params.topics = Some(topics);
            continue;
        }
        if name == "now" {
            params.now = Some(normalize_cli_timestamp(raw, "now")?);
            continue;
        }
        if name == "valid-from" || name == "valid-until" {
            let key = name.replace('-', "_");
            let normalized = normalize_cli_timestamp(raw, name)?;
            if key == "valid_from" {
                params.valid_from = Some(normalized);
            } else {
                params.valid_until = Some(normalized);
            }
            continue;
        }
        match name.as_str() {
            "role" => params.role = Some(raw.clone()),
            "holder" => params.holder = Some(raw.clone()),
            "lease-id" => params.lease_id = Some(raw.clone()),
            "grant-id" => params.grant_id = Some(raw.clone()),
            "from-realm" => params.from_realm = Some(raw.clone()),
            "to-realm" => params.to_realm = Some(raw.clone()),
            "from-role" => params.from_role = Some(raw.clone()),
            "to-role" => params.to_role = Some(raw.clone()),
            "topic" => params.topic = Some(raw.clone()),
            "handover" => params.handover = Some(raw.clone()),
            _ => {}
        }
    }
    Ok(params)
}

fn is_integer_text(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let start = if bytes[0] == b'-' { 1 } else { 0 };
    start < bytes.len() && bytes[start..].iter().all(u8::is_ascii_digit)
}

fn normalize_cli_timestamp(value: &str, label: &str) -> Result<String, RegistryError> {
    match normalize_timestamp(value) {
        Some(text) => Ok(text),
        None => Err(RegistryError::new(
            "E_PROTO",
            format!("{label} must be an RFC 3339 timestamp"),
        )
        .with_reason("invalid_timestamp")),
    }
}

fn usage() {
    let lines = [
        "mf-registry (rust)",
        "  init --state-dir <dir> --realm <realm> [--now <RFC3339>]",
        "  show|verify|role-list|grant-list|report|audit --state-dir <dir> [--now] [--all] [--limit N]",
        "  role-get --state-dir <dir> --role <role> [--now]",
        "  lease-claim --state-dir <dir> --role <role> --holder <principal> --expected-epoch <n>",
        "              [--ttl-ms <ms>] [--topics a,b] [--handover pending|drop] [--lease-id <id>] [--now] [--dry-run]",
        "  lease-renew --state-dir <dir> --role <role> --lease-id <id> --role-epoch <n> [--ttl-ms <ms>] [--now] [--dry-run]",
        "  lease-release --state-dir <dir> --role <role> --lease-id <id> --role-epoch <n> [--now] [--dry-run]",
        "  lease-transfer --state-dir <dir> --role <role> --lease-id <id> --holder <principal> [--role-epoch <n>]",
        "              [--ttl-ms <ms>] [--now] [--dry-run]",
        "  lease-revoke --state-dir <dir> --role <role> --lease-id <id> [--role-epoch <n>] [--now] [--dry-run]",
        "  grant-create --state-dir <dir> --from-realm <realm> --to-realm <realm> --from-role <role>",
        "              --to-role <role> --topics a,b --valid-from <ts> --valid-until <ts> [--grant-id <id>] [--now] [--dry-run]",
        "  grant-revoke --state-dir <dir> --grant-id <id> [--now] [--dry-run]",
        "  grant-check --state-dir <dir> --grant-id <id> --to-realm <realm> --to-role <role> --topic <topic> [--now]",
        "  maintain --state-dir <dir> [--now] [--apply] [--dry-run]",
        "  --version",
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

fn print_error(error: &RegistryError) {
    let mut root = vec![
        ("ok", J::bool(false)),
        ("error", error.to_j()),
    ];
    let value = J::Obj(
        root.drain(..)
            .map(|(key, value)| (key.to_string(), value))
            .collect(),
    );
    println!("{}", value.compact());
}

pub fn run_cli(argv: &[String]) -> i32 {
    let parsed = parse_args(argv);
    let (command, flags) = match parsed {
        Parsed::Help => {
            usage();
            return 0;
        }
        Parsed::Version => {
            println!("0.1.0-alpha.1");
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
    let state_dir = match flags.get("state-dir") {
        Some(Some(value)) if !value.is_empty() => value.clone(),
        _ => {
            eprintln!("--state-dir is required");
            usage();
            return 3;
        }
    };
    if command == "init" {
        for name in flags.keys() {
            if !spec.allowed.contains(&name.as_str()) {
                eprintln!("unknown flag for init: --{name}");
                usage();
                return 3;
            }
        }
        let realm = match flags.get("realm") {
            Some(Some(value)) if !value.is_empty() => value.clone(),
            _ => {
                eprintln!("init requires --realm");
                usage();
                return 3;
            }
        };
        let now = match flags.get("now") {
            Some(Some(value)) => value.clone(),
            _ => now_timestamp(),
        };
        match init_registry(&state_dir, &realm, &now) {
            Ok(result) => {
                println!("{}", result.compact());
                0
            }
            Err(error) => {
                print_error(&error);
                2
            }
        }
    } else {
        let params = match to_params(&command, &flags) {
            Ok(params) => params,
            Err(error) => {
                eprintln!(
                    "{} ({})",
                    error.message,
                    error.reason.unwrap_or(error.code)
                );
                usage();
                return 3;
            }
        };
        match run_registry_op(&state_dir, &command, &params) {
            Ok(result) => {
                println!("{}", result.compact());
                0
            }
            Err(error) => {
                print_error(&error);
                2
            }
        }
    }
}
