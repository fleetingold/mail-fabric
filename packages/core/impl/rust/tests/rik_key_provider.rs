// M1.4 Rust key-provider tests: RIK seed reading through `plaintext` (default)
// and Windows DPAPI (CurrentUser).
//
// TEST MATERIAL ONLY: synthetic Ed25519 seed text, no realm/mailbox/production
// key. The DPAPI cases protect a synthetic seed under the current Windows user,
// read it back through the same provider the CLI uses, and prove the private
// key never appears in an error, CLI output or evidence string. A real second
// Windows profile is not available in this environment, so the "foreign user"
// case rewrites the DPAPI master-key GUID to point at another master key; DPAPI
// resolves it exactly like a blob from a different user and fails closed.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};

use mf_broker::rik_cli::{
    dpapi_protect_bytes, dpapi_unprotect_bytes, load_rik_key, load_rik_key_with_provider,
    normalize_key_provider, read_seed_bytes, verify_detached, KeyProvider,
};

const BIN: &str = env!("CARGO_BIN_EXE_mf-rik");
const ISSUER: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/rik-issuer");
const RIK_CLI_FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/rik-cli");
const CROSS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/cross-realm-rik");
const NOW: &str = "2026-12-13T04:00:00.000Z";
const EXPIRES: &str = "2026-12-14T04:00:00.000Z";
const GRANT: &str = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f80";
const GRANT_BUNDLE_ID: &str = "bundle-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f90";
const REVOKE_BUNDLE_ID: &str = "bundle-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f91";
const EXPORT_BUNDLE_ID: &str = "bundle-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
// Distinctive synthetic seed (64 hex characters) so a leak assertion cannot
// collide with a hash.
const SYNTHETIC_SEED: &str = concat!(
    "feedfacecafebeef",
    "feedfacecafebeef",
    "feedfacecafebeef",
    "feedfacecafebeef"
);

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = NEXT_DIR.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "mf-m14-key-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        TempDir(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn issuer_path(name: &str) -> String {
    Path::new(ISSUER).join(name).to_string_lossy().to_string()
}

fn rik_cli_path(name: &str) -> String {
    Path::new(RIK_CLI_FIXTURES)
        .join(name)
        .to_string_lossy()
        .to_string()
}

fn cross_path(name: &str) -> String {
    Path::new(CROSS).join(name).to_string_lossy().to_string()
}

fn run(args: &[String]) -> Output {
    Command::new(BIN).args(args).output().expect("spawn mf-rik")
}

fn json_of(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "stdout is not JSON: {error}\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn assert_error(value: &Value, code: &str, reason: &str) {
    assert_eq!(value["ok"], json!(false), "unexpected output: {value}");
    assert_eq!(value["error"]["code"], json!(code), "unexpected code: {value}");
    assert_eq!(
        value["error"]["reason"],
        json!(reason),
        "unexpected reason: {value}"
    );
}

fn assert_no_seed_leak(text: &str, seed: &str, label: &str) {
    assert!(
        !text.contains(seed),
        "{label}: output contains the decrypted seed"
    );
}

fn sign_args(command: &str, registry: &Path, seed: &str, out: &Path, extra: &[&str]) -> Vec<String> {
    let bundle_id = if command == "grant-sign" {
        GRANT_BUNDLE_ID
    } else {
        REVOKE_BUNDLE_ID
    };
    let mut args = vec![
        command.to_string(),
        "--state-dir".to_string(),
        registry.to_string_lossy().to_string(),
        "--realm".to_string(),
        "win-a".to_string(),
        "--trust".to_string(),
        cross_path("trust.json"),
        "--rik-key".to_string(),
        seed.to_string(),
        "--rik-key-id".to_string(),
        "rik-win-a-1".to_string(),
        "--grant-id".to_string(),
        GRANT.to_string(),
        "--out".to_string(),
        out.to_string_lossy().to_string(),
        "--now".to_string(),
        NOW.to_string(),
        "--expires-at".to_string(),
        EXPIRES.to_string(),
        "--bundle-id".to_string(),
        bundle_id.to_string(),
    ];
    for value in extra {
        args.push((*value).to_string());
    }
    args
}

#[cfg(windows)]
fn protect_file(dir: &TempDir, name: &str, plaintext: &[u8]) -> PathBuf {
    let blob = dpapi_protect_bytes(plaintext).expect("protect synthetic seed");
    assert!(blob.starts_with(&[0x01, 0x00, 0x00, 0x00]));
    assert_eq!(&blob[4..20], &[
        0xd0, 0x8c, 0x9d, 0xdf, 0x01, 0x15, 0xd1, 0x11, 0x8c, 0x7a, 0x00, 0xc0, 0x4f, 0xc2,
        0x97, 0xeb,
    ]);
    let file = dir.path().join(name);
    fs::write(&file, blob).expect("write DPAPI blob");
    file
}

#[test]
fn provider_selection_and_plaintext_compatibility() {
    assert_eq!(normalize_key_provider(None).unwrap(), KeyProvider::Plaintext);
    assert_eq!(
        normalize_key_provider(Some("")).unwrap(),
        KeyProvider::Plaintext
    );
    assert_eq!(
        normalize_key_provider(Some("plaintext")).unwrap(),
        KeyProvider::Plaintext
    );
    assert_eq!(
        normalize_key_provider(Some("dpapi")).unwrap(),
        KeyProvider::Dpapi
    );
    let error = normalize_key_provider(Some("kms")).unwrap_err();
    assert_eq!(error.code, "E_PROTO");
    assert_eq!(error.reason, "rik_key_provider_invalid");

    let dir = TempDir::new("plain");
    let seed_text = format!("{SYNTHETIC_SEED}\n");
    let seed_file = dir.path().join("rik-seed.hex");
    fs::write(&seed_file, &seed_text).expect("write seed");
    let seed_path = seed_file.to_string_lossy().to_string();

    let raw = read_seed_bytes(&seed_path, None).expect("read plaintext");
    assert_eq!(raw, seed_text.as_bytes());
    let explicit_raw = read_seed_bytes(&seed_path, Some("plaintext")).expect("read explicit");
    assert_eq!(explicit_raw, raw);

    let mut expected_seed = [0u8; 32];
    let pattern = [0xfe, 0xed, 0xfa, 0xce, 0xca, 0xfe, 0xbe, 0xef];
    for (index, byte) in expected_seed.iter_mut().enumerate() {
        *byte = pattern[index % pattern.len()];
    }
    let expected = SigningKey::from_bytes(&expected_seed).verifying_key();

    let loaded = load_rik_key(&seed_path, "rik-win-a-1").expect("default plaintext");
    let explicit =
        load_rik_key_with_provider(&seed_path, "rik-win-a-1", Some("plaintext"))
            .expect("explicit plaintext");
    assert_eq!(loaded.verifying_key().to_bytes(), expected.to_bytes());
    assert_eq!(explicit.verifying_key().to_bytes(), expected.to_bytes());
    assert_eq!(loaded.key_id, "rik-win-a-1");

    let base64_seed = URL_SAFE_NO_PAD.encode(expected_seed);
    let base64_file = dir.path().join("rik-seed.b64");
    fs::write(&base64_file, format!("{base64_seed}\n")).expect("write base64url seed");
    let base64_key = load_rik_key(&base64_file.to_string_lossy(), "rik-win-a-1")
        .expect("base64url plaintext");
    assert_eq!(base64_key.verifying_key().to_bytes(), expected.to_bytes());
}

#[test]
fn plaintext_fail_closed_and_provider_validation() {
    let dir = TempDir::new("plain-errors");
    let missing = dir.path().join("absent.hex");
    let missing_path = missing.to_string_lossy().to_string();
    let error = load_rik_key(&missing_path, "rik-win-a-1").unwrap_err();
    assert_eq!((error.code, error.reason), ("E_PROTO", "rik_key_unreadable"));

    let bad = dir.path().join("bad.hex");
    fs::write(&bad, "not-a-seed\n").expect("write bad seed");
    let error = load_rik_key(&bad.to_string_lossy(), "rik-win-a-1").unwrap_err();
    assert_eq!((error.code, error.reason), ("E_PROTO", "rik_key_invalid"));

    let large = dir.path().join("large.hex");
    fs::write(&large, "a".repeat(4097)).expect("write oversized seed");
    let error = load_rik_key(&large.to_string_lossy(), "rik-win-a-1").unwrap_err();
    assert_eq!((error.code, error.reason), ("E_PROTO", "rik_key_too_large"));

    let valid = dir.path().join("valid.hex");
    fs::write(&valid, format!("{SYNTHETIC_SEED}\n")).expect("write valid seed");
    let error = load_rik_key(&valid.to_string_lossy(), "").unwrap_err();
    assert_eq!((error.code, error.reason), ("E_PROTO", "rik_key_id_invalid"));
    let error = load_rik_key(&valid.to_string_lossy(), &"k".repeat(129)).unwrap_err();
    assert_eq!((error.code, error.reason), ("E_PROTO", "rik_key_id_invalid"));

    let error = read_seed_bytes(&missing_path, Some("kms")).unwrap_err();
    assert_eq!(
        (error.code, error.reason),
        ("E_PROTO", "rik_key_provider_invalid")
    );
}

#[test]
fn dpapi_precheck_and_protect_validation() {
    let error = dpapi_unprotect_bytes(&[0u8; 63]).unwrap_err();
    assert_eq!(
        (error.code, error.reason),
        ("E_PROTO", "rik_dpapi_blob_invalid")
    );
    let mut bad_version = vec![0u8; 64];
    bad_version[0] = 0x02;
    let error = dpapi_unprotect_bytes(&bad_version).unwrap_err();
    assert_eq!(error.reason, "rik_dpapi_blob_invalid");
    let mut bad_provider = vec![0u8; 64];
    bad_provider[..4].copy_from_slice(&[0x01, 0x00, 0x00, 0x00]);
    bad_provider[4] = 0x00;
    let error = dpapi_unprotect_bytes(&bad_provider).unwrap_err();
    assert_eq!(error.reason, "rik_dpapi_blob_invalid");
    let error = dpapi_unprotect_bytes(&vec![0u8; 16385]).unwrap_err();
    assert_eq!(
        (error.code, error.reason),
        ("E_PROTO", "rik_dpapi_too_large")
    );

    let error = dpapi_protect_bytes(&[]).unwrap_err();
    assert_eq!(
        (error.code, error.reason),
        ("E_PROTO", "rik_dpapi_plaintext_invalid")
    );
    let error = dpapi_protect_bytes(&vec![b'a'; 4097]).unwrap_err();
    assert_eq!((error.code, error.reason), ("E_PROTO", "rik_key_too_large"));
}

#[cfg(windows)]
#[test]
fn dpapi_current_user_round_trip_yields_the_same_key() {
    let dir = TempDir::new("dpapi-roundtrip");
    let seed_text = SYNTHETIC_SEED.to_string();
    let blob_file = protect_file(&dir, "rik-seed.dpapi", seed_text.as_bytes());
    let blob = fs::read(&blob_file).expect("read DPAPI blob");
    let mut unprotected = dpapi_unprotect_bytes(&blob).expect("unprotect blob");
    assert_eq!(unprotected, seed_text.as_bytes());
    unprotected.fill(0);

    let via_dpapi =
        load_rik_key_with_provider(&blob_file.to_string_lossy(), "rik-win-a-1", Some("dpapi"))
            .expect("load DPAPI key");
    let plain_file = dir.path().join("rik-seed.hex");
    fs::write(&plain_file, format!("{seed_text}\n")).expect("write plaintext seed");
    let via_plaintext = load_rik_key(&plain_file.to_string_lossy(), "rik-win-a-1")
        .expect("load plaintext key");
    assert_eq!(
        via_dpapi.verifying_key().to_bytes(),
        via_plaintext.verifying_key().to_bytes()
    );
    assert_eq!(via_dpapi.key_id, "rik-win-a-1");

    let message = b"m14-dpapi-round-trip";
    let signature = via_dpapi.sign(message);
    assert!(verify_detached(
        &via_dpapi.verifying_key().to_bytes(),
        message,
        &signature
    ));

    let second_blob = protect_file(&dir, "rik-seed-2.dpapi", seed_text.as_bytes());
    let via_second = load_rik_key_with_provider(
        &second_blob.to_string_lossy(),
        "rik-win-a-1",
        Some("dpapi"),
    )
    .expect("load second DPAPI key");
    assert_eq!(
        via_dpapi.verifying_key().to_bytes(),
        via_second.verifying_key().to_bytes()
    );
}

#[cfg(windows)]
#[test]
fn dpapi_fail_closed_without_key_material() {
    let dir = TempDir::new("dpapi-fail");
    let seed_text = SYNTHETIC_SEED.to_string();

    let missing = dir.path().join("absent.dpapi");
    let error = read_seed_bytes(&missing.to_string_lossy(), Some("dpapi")).unwrap_err();
    assert_eq!(
        (error.code, error.reason),
        ("E_PROTO", "rik_dpapi_unreadable")
    );

    let huge = dir.path().join("huge.dpapi");
    fs::write(&huge, vec![0x41u8; 16385]).expect("write oversized blob");
    let error = read_seed_bytes(&huge.to_string_lossy(), Some("dpapi")).unwrap_err();
    assert_eq!((error.code, error.reason), ("E_PROTO", "rik_dpapi_too_large"));

    let good_blob = dpapi_protect_bytes(seed_text.as_bytes()).expect("protect seed");

    let mut bad_version = good_blob.clone();
    bad_version[0] = 0x02;
    let error = dpapi_unprotect_bytes(&bad_version).unwrap_err();
    assert_eq!((error.code, error.reason), ("E_PROTO", "rik_dpapi_blob_invalid"));

    let mut bad_provider = good_blob.clone();
    bad_provider[4] = 0x00;
    let error = dpapi_unprotect_bytes(&bad_provider).unwrap_err();
    assert_eq!((error.code, error.reason), ("E_PROTO", "rik_dpapi_blob_invalid"));

    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut corrupted = good_blob.clone();
    let last = corrupted.len() - 1;
    corrupted[last] ^= 0xff;
    cases.push(("corrupted ciphertext", corrupted));
    cases.push(("truncated", good_blob[..good_blob.len() - 16].to_vec()));
    let mut foreign_key = good_blob.clone();
    foreign_key[24..40].fill(0xaa);
    cases.push(("foreign master key", foreign_key));

    for (label, bytes) in cases {
        let file = dir.path().join("bad.dpapi");
        fs::write(&file, bytes).expect("write bad blob");
        let error = read_seed_bytes(&file.to_string_lossy(), Some("dpapi")).unwrap_err();
        assert_eq!(
            (error.code, error.reason),
            ("E_PROTO", "rik_dpapi_unprotect_failed"),
            "{label}"
        );
        let serialized = format!("{} {} {}", error.code, error.reason, error.message);
        assert_no_seed_leak(&serialized, &seed_text, label);
    }

    let non_seed = protect_file(&dir, "not-a-seed.dpapi", b"not-a-seed\n");
    let error = load_rik_key_with_provider(
        &non_seed.to_string_lossy(),
        "rik-win-a-1",
        Some("dpapi"),
    )
    .unwrap_err();
    assert_eq!((error.code, error.reason), ("E_PROTO", "rik_key_invalid"));
}

#[cfg(windows)]
#[test]
fn cli_dpapi_signing_matches_plaintext_and_node_fixture() {
    let dir = TempDir::new("cli-dpapi-sign");
    let seed_text = fs::read(issuer_path("rik-seed-a.hex")).expect("read fixture seed");
    let seed_text = String::from_utf8(seed_text).expect("seed is utf8");
    let seed_trimmed = seed_text.trim();
    let protected = protect_file(&dir, "rik-seed-a.dpapi", seed_trimmed.as_bytes());

    let grant_registry = dir.path().join("grant-registry");
    fs::create_dir_all(&grant_registry).expect("create registry dir");
    fs::copy(
        issuer_path("registry.json"),
        grant_registry.join("registry.json"),
    )
    .expect("copy registry");
    let plain_out = dir.path().join("grant-plain.json");
    let dpapi_out = dir.path().join("grant-dpapi.json");
    let plain = run(&sign_args(
        "grant-sign",
        &grant_registry,
        &issuer_path("rik-seed-a.hex"),
        &plain_out,
        &[],
    ));
    assert_eq!(
        plain.status.code(),
        Some(0),
        "plaintext grant-sign failed: {}",
        String::from_utf8_lossy(&plain.stderr)
    );
    let dpapi = run(&sign_args(
        "grant-sign",
        &grant_registry,
        &protected.to_string_lossy(),
        &dpapi_out,
        &["--rik-key-provider", "dpapi"],
    ));
    assert_eq!(
        dpapi.status.code(),
        Some(0),
        "DPAPI grant-sign failed: {}\n{}",
        String::from_utf8_lossy(&dpapi.stdout),
        String::from_utf8_lossy(&dpapi.stderr)
    );
    let plain_json = json_of(&plain);
    let dpapi_json = json_of(&dpapi);
    assert_eq!(dpapi_json["ok"], json!(true));
    assert_eq!(dpapi_json["sha256"], plain_json["sha256"]);
    let expected = fs::read(issuer_path("bundle-grant-signed.json")).expect("Node fixture");
    assert_eq!(fs::read(&dpapi_out).expect("dpapi bundle"), expected);
    assert_no_seed_leak(
        &String::from_utf8_lossy(&dpapi.stdout),
        seed_trimmed,
        "successful DPAPI sign stdout",
    );
    assert_no_seed_leak(
        &String::from_utf8_lossy(&dpapi.stderr),
        seed_trimmed,
        "successful DPAPI sign stderr",
    );

    let revoke_registry = dir.path().join("revoke-registry");
    fs::create_dir_all(&revoke_registry).expect("create revoke registry dir");
    fs::copy(
        issuer_path("registry-revoked.json"),
        revoke_registry.join("registry.json"),
    )
    .expect("copy revoked registry");
    let revoke_out = dir.path().join("revoke-dpapi.json");
    let revoke = run(&sign_args(
        "revoke-sign",
        &revoke_registry,
        &protected.to_string_lossy(),
        &revoke_out,
        &["--rik-key-provider", "dpapi"],
    ));
    assert_eq!(
        revoke.status.code(),
        Some(0),
        "DPAPI revoke-sign failed: {}\n{}",
        String::from_utf8_lossy(&revoke.stdout),
        String::from_utf8_lossy(&revoke.stderr)
    );
    assert_eq!(
        fs::read(&revoke_out).expect("dpapi revoke bundle"),
        fs::read(issuer_path("bundle-revoke-signed.json")).expect("Node revoke fixture")
    );
    assert_no_seed_leak(
        &String::from_utf8_lossy(&revoke.stdout),
        seed_trimmed,
        "successful DPAPI revoke stdout",
    );
}

#[cfg(windows)]
#[test]
fn cli_dpapi_export_matches_node_fixture() {
    let dir = TempDir::new("cli-dpapi-export");
    let seed_text = fs::read(rik_cli_path("rik-seed-b.hex")).expect("read fixture seed");
    let seed_text = String::from_utf8(seed_text).expect("seed is utf8");
    let protected = protect_file(&dir, "rik-seed-b.dpapi", seed_text.trim().as_bytes());

    let state = dir.path().join("state");
    fs::create_dir_all(&state).expect("create state dir");
    fs::copy(cross_path("store-valid.json"), state.join("peer-grants.json"))
        .expect("copy store-valid");
    let out = dir.path().join("export.json");
    let args = vec![
        "grant-export".to_string(),
        "--state-dir".to_string(),
        state.to_string_lossy().to_string(),
        "--realm".to_string(),
        "win-b".to_string(),
        "--trust".to_string(),
        cross_path("trust.json"),
        "--rik-key".to_string(),
        protected.to_string_lossy().to_string(),
        "--rik-key-id".to_string(),
        "rik-win-b-1".to_string(),
        "--rik-key-provider".to_string(),
        "dpapi".to_string(),
        "--out".to_string(),
        out.to_string_lossy().to_string(),
        "--all".to_string(),
        "--now".to_string(),
        NOW.to_string(),
        "--expires-at".to_string(),
        EXPIRES.to_string(),
        "--bundle-id".to_string(),
        EXPORT_BUNDLE_ID.to_string(),
    ];
    let output = run(&args);
    assert_eq!(
        output.status.code(),
        Some(0),
        "DPAPI grant-export failed: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read(&out).expect("exported bundle"),
        fs::read(rik_cli_path("bundle-export-valid.json")).expect("Node export fixture")
    );
    assert_no_seed_leak(
        &String::from_utf8_lossy(&output.stdout),
        seed_text.trim(),
        "successful DPAPI export stdout",
    );
}

#[test]
fn cli_rejects_unknown_provider_without_output() {
    let dir = TempDir::new("cli-unknown-provider");
    let registry = dir.path().join("registry");
    fs::create_dir_all(&registry).expect("create registry dir");
    fs::copy(
        issuer_path("registry.json"),
        registry.join("registry.json"),
    )
    .expect("copy registry");
    let out = dir.path().join("grant.json");
    let result = run(&sign_args(
        "grant-sign",
        &registry,
        &issuer_path("rik-seed-a.hex"),
        &out,
        &["--rik-key-provider", "kms"],
    ));
    assert_eq!(result.status.code(), Some(2));
    let value = json_of(&result);
    assert_error(&value, "E_PROTO", "rik_key_provider_invalid");
    assert!(!out.exists(), "unknown provider must not write a bundle");
}

#[cfg(windows)]
#[test]
fn cli_dpapi_failures_write_no_bundle_and_leak_no_seed() {
    let dir = TempDir::new("cli-dpapi-fail");
    let registry = dir.path().join("registry");
    fs::create_dir_all(&registry).expect("create registry dir");
    fs::copy(
        issuer_path("registry.json"),
        registry.join("registry.json"),
    )
    .expect("copy registry");

    let out = dir.path().join("missing.json");
    let result = run(&sign_args(
        "grant-sign",
        &registry,
        &dir.path().join("absent.dpapi").to_string_lossy(),
        &out,
        &["--rik-key-provider", "dpapi"],
    ));
    assert_eq!(result.status.code(), Some(2));
    assert_error(&json_of(&result), "E_PROTO", "rik_dpapi_unreadable");
    assert!(!out.exists());

    let seed_text = SYNTHETIC_SEED.to_string();
    let mut blob = dpapi_protect_bytes(seed_text.as_bytes()).expect("protect synthetic seed");
    let last = blob.len() - 1;
    blob[last] ^= 0xff;
    let corrupt = dir.path().join("corrupt.dpapi");
    fs::write(&corrupt, &blob).expect("write corrupt blob");
    let out = dir.path().join("corrupt.json");
    let result = run(&sign_args(
        "grant-sign",
        &registry,
        &corrupt.to_string_lossy(),
        &out,
        &["--rik-key-provider", "dpapi"],
    ));
    assert_eq!(result.status.code(), Some(2));
    let value = json_of(&result);
    assert_error(&value, "E_PROTO", "rik_dpapi_unprotect_failed");
    assert!(!out.exists());
    assert_no_seed_leak(
        &String::from_utf8_lossy(&result.stdout),
        &seed_text,
        "failed DPAPI CLI stdout",
    );
    assert_no_seed_leak(
        &String::from_utf8_lossy(&result.stderr),
        &seed_text,
        "failed DPAPI CLI stderr",
    );

    let bad_header = dir.path().join("bad-header.dpapi");
    fs::write(&bad_header, b"this is not a dpapi blob").expect("write bad header blob");
    let out = dir.path().join("bad-header.json");
    let result = run(&sign_args(
        "grant-sign",
        &registry,
        &bad_header.to_string_lossy(),
        &out,
        &["--rik-key-provider", "dpapi"],
    ));
    assert_eq!(result.status.code(), Some(2));
    assert_error(&json_of(&result), "E_PROTO", "rik_dpapi_blob_invalid");
    assert!(!out.exists());
}
