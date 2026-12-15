// Rust RIK offline grant/revoke bundle CLI (import/export/sign).
//
// The CLI is a local management surface: it reads and writes only a
// `--state-dir` (peer-grant store for import/export, registry for signing), a
// trust file, an explicitly supplied RIK seed file and a bundle file. It never
// touches the mf/0 wire, the mailbox, DSH state, credentials or a production
// path, and it never changes `policy/1`.
//
// Commands:
//   grant-export | grant-import | revoke-export | revoke-import
//   grant-sign   | revoke-sign
//
// Bundles are strict JSON, JCS-signed by the exporting/signing realm RIK; the
// records they carry keep their own issuer RIK signatures.

mod bundle;
mod issuer;
mod key;
mod key_provider;

pub use bundle::{
    export_bundle, import_bundle, normalize_time, now_timestamp, parse_bundle, ExportOptions,
    ImportOptions, ParsedBundle, BUNDLE_FORMAT, MAX_BUNDLE_BYTES, PEER_GRANTS_AUDIT_FILE,
};
pub use issuer::{sign_bundle, SignOptions};
pub use key::{load_rik_key, load_rik_key_with_provider, verify_detached, RikKey};
pub use key_provider::{
    dpapi_protect_bytes, dpapi_unprotect_bytes, normalize_key_provider, read_seed_bytes,
    KeyProvider,
};

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;

use serde_json::{json, Value};

use crate::transport::trust::TrustStore;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordKind {
    Grant,
    Revoke,
}

impl RecordKind {
    pub fn label(self) -> &'static str {
        match self {
            RecordKind::Grant => "grant",
            RecordKind::Revoke => "revoke",
        }
    }
}

#[derive(Debug, Clone)]
pub struct CliError {
    pub code: &'static str,
    pub reason: &'static str,
    pub message: String,
}

impl CliError {
    pub fn new(
        code: &'static str,
        reason: &'static str,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            reason,
            message: message.into(),
        }
    }
}

enum Failure {
    Usage(String),
    Domain(CliError),
}

impl From<CliError> for Failure {
    fn from(error: CliError) -> Self {
        Failure::Domain(error)
    }
}

struct Flags {
    values: BTreeMap<String, String>,
    bools: BTreeSet<String>,
}

const EXPORT_VALUES: [&str; 11] = [
    "state-dir",
    "realm",
    "trust",
    "now",
    "out",
    "rik-key",
    "rik-key-id",
    "rik-key-provider",
    "grant-id",
    "expires-at",
    "bundle-id",
];
const IMPORT_VALUES: [&str; 5] = ["state-dir", "realm", "trust", "now", "bundle"];
const SIGN_VALUES: [&str; 18] = [
    "state-dir",
    "realm",
    "trust",
    "now",
    "out",
    "rik-key",
    "rik-key-id",
    "rik-key-provider",
    "grant-id",
    "expires-at",
    "bundle-id",
    "from-principal",
    "from-role",
    "to-realm",
    "to-role",
    "topics",
    "valid-from",
    "valid-until",
];

fn parse_flags(
    args: &[String],
    allowed_values: &[&str],
    allowed_bools: &[&str],
) -> Result<Flags, String> {
    let mut values = BTreeMap::new();
    let mut bools = BTreeSet::new();
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if !arg.starts_with("--") {
            return Err(format!("unexpected argument: {arg}"));
        }
        let name = &arg[2..];
        if name.is_empty() {
            return Err("empty flag name".to_string());
        }
        if allowed_bools.contains(&name) {
            if bools.contains(name) || values.contains_key(name) {
                return Err(format!("duplicate flag: --{name}"));
            }
            bools.insert(name.to_string());
            index += 1;
            continue;
        }
        if !allowed_values.contains(&name) {
            return Err(format!("unknown flag: --{name}"));
        }
        if values.contains_key(name) || bools.contains(name) {
            return Err(format!("duplicate flag: --{name}"));
        }
        let Some(value) = args.get(index + 1) else {
            return Err(format!("missing value for --{name}"));
        };
        if value.starts_with("--") && value.len() > 2 {
            return Err(format!("missing value for --{name}"));
        }
        values.insert(name.to_string(), value.clone());
        index += 2;
    }
    Ok(Flags { values, bools })
}

fn required(flags: &Flags, name: &str) -> Result<String, Failure> {
    match flags.values.get(name) {
        Some(value) if !value.is_empty() => Ok(value.clone()),
        _ => Err(Failure::Usage(format!("--{name} is required"))),
    }
}

fn optional(flags: &Flags, name: &str) -> Option<String> {
    flags.values.get(name).cloned()
}

fn trust_from(flags: &Flags) -> Result<TrustStore, Failure> {
    let trust_file = required(flags, "trust")?;
    TrustStore::load(&trust_file).map_err(|error| {
        Failure::Domain(CliError::new(
            "E_PROTO",
            "trust_invalid",
            format!("cannot load trust file: {}", error.message),
        ))
    })
}

fn now_from(flags: &Flags) -> Result<String, Failure> {
    match optional(flags, "now") {
        Some(raw) => normalize_time(&raw)
            .map(|(text, _)| text)
            .map_err(Failure::Domain),
        None => Ok(now_timestamp()),
    }
}

fn read_bundle(path: &str) -> Result<Vec<u8>, CliError> {
    if let Ok(metadata) = std::fs::metadata(path) {
        if metadata.len() > MAX_BUNDLE_BYTES {
            return Err(CliError::new(
                "E_PROTO",
                "bundle_too_large",
                format!("bundle is larger than {MAX_BUNDLE_BYTES} bytes"),
            ));
        }
    }
    std::fs::read(path).map_err(|error| {
        CliError::new(
            "E_PROTO",
            "bundle_unreadable",
            format!("cannot read bundle file: {error}"),
        )
    })
}

fn run_export(args: &[String], kind: RecordKind) -> Result<Value, Failure> {
    let flags = parse_flags(args, &EXPORT_VALUES, &["all"]).map_err(Failure::Usage)?;
    let state_dir = required(&flags, "state-dir")?;
    let realm = required(&flags, "realm")?;
    let trust = trust_from(&flags)?;
    let now = now_from(&flags)?;
    let out = required(&flags, "out")?;
    let rik_key = required(&flags, "rik-key")?;
    let rik_key_id = required(&flags, "rik-key-id")?;
    let grant_id = optional(&flags, "grant-id");
    let all = flags.bools.contains("all");
    if all && grant_id.is_some() {
        return Err(Failure::Usage(
            "--all and --grant-id are mutually exclusive".to_string(),
        ));
    }
    if !all && grant_id.is_none() {
        return Err(Failure::Usage(
            "export requires --grant-id or --all".to_string(),
        ));
    }
    let provider = optional(&flags, "rik-key-provider");
    let key = load_rik_key_with_provider(&rik_key, &rik_key_id, provider.as_deref())
        .map_err(Failure::Domain)?;
    let expires_at = optional(&flags, "expires-at");
    let bundle_id = optional(&flags, "bundle-id");
    export_bundle(&ExportOptions {
        state_dir: &state_dir,
        realm: &realm,
        trust: &trust,
        key: &key,
        kind,
        grant_id: grant_id.as_deref(),
        all,
        now: &now,
        expires_at: expires_at.as_deref(),
        bundle_id: bundle_id.as_deref(),
        out: &out,
    })
    .map_err(Failure::Domain)
}

fn run_import(args: &[String], kind: RecordKind) -> Result<Value, Failure> {
    let flags = parse_flags(args, &IMPORT_VALUES, &["dry-run"]).map_err(Failure::Usage)?;
    let state_dir = required(&flags, "state-dir")?;
    let realm = required(&flags, "realm")?;
    let trust = trust_from(&flags)?;
    let now = now_from(&flags)?;
    let bundle_path = required(&flags, "bundle")?;
    let raw = read_bundle(&bundle_path).map_err(Failure::Domain)?;
    let dry_run = flags.bools.contains("dry-run");
    import_bundle(&ImportOptions {
        state_dir: &state_dir,
        realm: &realm,
        trust: &trust,
        kind,
        raw: &raw,
        now: &now,
        dry_run,
    })
    .map_err(Failure::Domain)
}

const SELECTOR_FLAGS: [&str; 6] = [
    "from-role",
    "to-realm",
    "to-role",
    "topics",
    "valid-from",
    "valid-until",
];

fn run_sign(args: &[String], kind: RecordKind) -> Result<Value, Failure> {
    let flags = parse_flags(args, &SIGN_VALUES, &["dry-run"]).map_err(Failure::Usage)?;
    let state_dir = required(&flags, "state-dir")?;
    let realm = required(&flags, "realm")?;
    let trust = trust_from(&flags)?;
    let now = now_from(&flags)?;
    let out = required(&flags, "out")?;
    let rik_key = required(&flags, "rik-key")?;
    let rik_key_id = required(&flags, "rik-key-id")?;
    let grant_id = optional(&flags, "grant-id");
    let selector_present = SELECTOR_FLAGS
        .iter()
        .any(|name| flags.values.contains_key(*name));
    if kind == RecordKind::Revoke && grant_id.is_none() {
        return Err(Failure::Usage("--grant-id is required".to_string()));
    }
    if kind == RecordKind::Grant && grant_id.is_none() && !selector_present {
        return Err(Failure::Usage(
            "grant-sign requires --grant-id or the full grant selector".to_string(),
        ));
    }
    if grant_id.is_some() && selector_present {
        return Err(Failure::Usage(
            "--grant-id and the grant selector are mutually exclusive".to_string(),
        ));
    }
    if selector_present {
        for name in SELECTOR_FLAGS {
            if !flags.values.contains_key(name) {
                return Err(Failure::Usage(format!(
                    "the grant selector requires --{name}"
                )));
            }
        }
    }
    let provider = optional(&flags, "rik-key-provider");
    let key = load_rik_key_with_provider(&rik_key, &rik_key_id, provider.as_deref())
        .map_err(Failure::Domain)?;
    let expires_at = optional(&flags, "expires-at");
    let bundle_id = optional(&flags, "bundle-id");
    let from_principal = optional(&flags, "from-principal");
    let from_role = optional(&flags, "from-role");
    let to_realm = optional(&flags, "to-realm");
    let to_role = optional(&flags, "to-role");
    let topics = optional(&flags, "topics");
    let valid_from = optional(&flags, "valid-from");
    let valid_until = optional(&flags, "valid-until");
    let dry_run = flags.bools.contains("dry-run");
    sign_bundle(&SignOptions {
        state_dir: &state_dir,
        realm: &realm,
        trust: &trust,
        kind,
        key: &key,
        grant_id: grant_id.as_deref(),
        from_role: from_role.as_deref(),
        to_realm: to_realm.as_deref(),
        to_role: to_role.as_deref(),
        topics: topics.as_deref(),
        valid_from: valid_from.as_deref(),
        valid_until: valid_until.as_deref(),
        from_principal: from_principal.as_deref(),
        now: &now,
        expires_at: expires_at.as_deref(),
        bundle_id: bundle_id.as_deref(),
        out: &out,
        dry_run,
    })
    .map_err(Failure::Domain)
}

fn print_json(value: &Value) {
    match serde_json::to_string(value) {
        Ok(text) => println!("{text}"),
        Err(error) => eprintln!("cannot encode JSON: {error}"),
    }
}

fn print_error(error: &CliError) {
    print_json(&json!({
        "ok": false,
        "error": {
            "code": error.code,
            "reason": error.reason,
            "message": error.message,
        },
    }));
}

fn usage() {
    let lines = [
        "mf-rik (rust) offline RIK grant/revoke bundle CLI",
        "  grant-export --state-dir <dir> --realm <realm> --trust <file>",
        "               --rik-key <seed-file> --rik-key-id <id> --out <bundle>",
        "               [--rik-key-provider plaintext|dpapi]",
        "               (--grant-id <id> | --all) [--now <RFC3339>] [--expires-at <RFC3339>]",
        "               [--bundle-id bundle-<uuidv7>]",
        "  grant-import --state-dir <dir> --realm <realm> --trust <file>",
        "               --bundle <file> [--now <RFC3339>] [--dry-run]",
        "  revoke-export ... (same as grant-export; revoke records)",
        "  revoke-import ... (same as grant-import; revoke records)",
        "  grant-sign --state-dir <registry-dir> --realm <issuer> --trust <file>",
        "             --rik-key <seed-file> --rik-key-id <id> --out <bundle>",
        "             [--rik-key-provider plaintext|dpapi]",
        "             (--grant-id <id> | --from-role <role> --to-realm <realm>",
        "              --to-role <role> --topics a,b --valid-from <ts> --valid-until <ts>)",
        "             [--from-principal <p>] [--now <RFC3339>] [--expires-at <RFC3339>]",
        "             [--bundle-id bundle-<uuidv7>] [--dry-run]",
        "  revoke-sign --state-dir <registry-dir> --realm <issuer> --trust <file>",
        "              --rik-key <seed-file> --rik-key-id <id> --grant-id <id> --out <bundle>",
        "              [--rik-key-provider plaintext|dpapi]",
        "              [--now <RFC3339>] [--expires-at <RFC3339>] [--bundle-id bundle-<uuidv7>] [--dry-run]",
        "  --version",
    ];
    let mut stderr = std::io::stderr();
    for line in lines {
        let _ = writeln!(stderr, "{line}");
    }
}

pub fn run_cli(args: &[String]) -> i32 {
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        usage();
        return 0;
    }
    if args.iter().any(|arg| arg == "--version") {
        println!("0.1.0-beta.1");
        return 0;
    }
    let Some(command) = args.first().map(String::as_str) else {
        eprintln!("missing command");
        usage();
        return 3;
    };
    let rest = &args[1..];
    let result = match command {
        "grant-export" => run_export(rest, RecordKind::Grant),
        "grant-import" => run_import(rest, RecordKind::Grant),
        "revoke-export" => run_export(rest, RecordKind::Revoke),
        "revoke-import" => run_import(rest, RecordKind::Revoke),
        "grant-sign" => run_sign(rest, RecordKind::Grant),
        "revoke-sign" => run_sign(rest, RecordKind::Revoke),
        _ => {
            eprintln!("unknown command: {command}");
            usage();
            return 3;
        }
    };
    match result {
        Ok(value) => {
            print_json(&value);
            0
        }
        Err(Failure::Usage(message)) => {
            eprintln!("{message}");
            usage();
            3
        }
        Err(Failure::Domain(error)) => {
            print_error(&error);
            2
        }
    }
}
