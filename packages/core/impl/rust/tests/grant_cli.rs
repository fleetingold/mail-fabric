// Black-box tests for the Rust local grant-quota CLI (Shape A).
//
// They run the real `mf-quota` binary against temporary state directories and
// a temporary local registry fixture. No DSH, mailbox or production state is
// read; the shared (Shape B) store is explicitly out of scope for Rust.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_mf-quota");
const T0: &str = "2026-12-14T04:00:00.000Z";
const T1: &str = "2026-12-14T04:00:01.000Z";
const T2: &str = "2026-12-14T04:00:02.000Z";
const GRANT: &str = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const LEASE: &str = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = NEXT_DIR.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!("mf-grant-{tag}-{}-{id}", std::process::id()));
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

fn run(args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .output()
        .expect("spawn mf-quota")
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

fn run_ok(args: &[&str]) -> Value {
    let output = run(args);
    assert_eq!(
        output.status.code(),
        Some(0),
        "command {args:?} failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    json_of(&output)
}

fn run_error(args: &[&str]) -> (i32, Value) {
    let output = run(args);
    let code = output.status.code().expect("exit code");
    (code, json_of(&output))
}

fn init_grant(dir: &Path, mode: &str) -> Value {
    run_ok(&[
        "grant-init",
        "--grant-state-dir",
        dir.to_str().unwrap(),
        "--realm",
        "win-a",
        "--mode",
        mode,
        "--now",
        T0,
    ])
}

fn config_file(dir: &Path, value: &Value) -> PathBuf {
    let path = dir.join("grant-config-input.json");
    fs::write(&path, serde_json::to_vec(value).unwrap()).expect("write config");
    path
}

fn registry_fixture(dir: &Path) -> PathBuf {
    let path = dir.join("registry");
    let state = path.to_str().unwrap();
    mf_broker::registry::init_registry(state, "win-a", T0).expect("init registry");
    let params = mf_broker::registry::Params {
        now: Some(T0.to_string()),
        role: Some("ops".to_string()),
        holder: Some("alice".to_string()),
        expected_epoch: Some(0),
        lease_id: Some(LEASE.to_string()),
        topics: Some(vec!["task".to_string(), "info".to_string()]),
        ttl_ms: Some(600_000),
        ..Default::default()
    };
    mf_broker::registry::run_registry_op(state, "lease-claim", &params).expect("claim lease");
    path
}

fn check_with_lease(dir: &Path, registry: &Path, limit: &str, now: &str) -> Value {
    run_ok(&[
        "grant-check",
        "--grant-state-dir",
        dir.to_str().unwrap(),
        "--grant-id",
        GRANT,
        "--grant-limit",
        limit,
        "--grant-role",
        "ops",
        "--registry-state-dir",
        registry.to_str().unwrap(),
        "--now",
        now,
    ])
}

#[test]
fn grant_init_report_show_verify_and_reinit_error() {
    let work = TempDir::new("init");
    let dir = work.path().join("grant");
    let result = init_grant(&dir, "enforce");
    assert_eq!(result["ok"], true);
    assert_eq!(result["op"], "grant.init");
    assert_eq!(result["mode"], "enforce");
    assert_eq!(result["window_ms"], 60000);
    assert!(dir.join("grant-quota-config.json").exists());
    assert!(dir.join("grant-quota.json").exists());
    let report = run_ok(&["grant-report", "--grant-state-dir", dir.to_str().unwrap(), "--now", T0]);
    assert_eq!(report["format"], "mf-grant-quota/1");
    assert_eq!(report["buckets"], json!([]));
    assert_eq!(report["audit"].as_array().unwrap().len(), 1);
    let show = run_ok(&["grant-show", "--grant-state-dir", dir.to_str().unwrap(), "--now", T0]);
    assert_eq!(show["config"]["store"]["kind"], "local");
    assert_eq!(show["state"]["format"], "mf-grant-quota/1");
    let verify = run_ok(&["grant-verify", "--grant-state-dir", dir.to_str().unwrap()]);
    assert_eq!(verify["valid"], true);
    let (code, error) = run_error(&[
        "grant-init",
        "--grant-state-dir",
        dir.to_str().unwrap(),
        "--now",
        T0,
    ]);
    assert_eq!(code, 2);
    assert_eq!(error["error"]["reason"], "grant_quota_exists");
}

#[test]
fn missing_and_unlimited_grants_do_not_count() {
    let work = TempDir::new("absent");
    let dir = work.path().join("grant");
    init_grant(&dir, "enforce");
    let before = fs::read(dir.join("grant-quota.json")).unwrap();
    let absent = run_ok(&["grant-check", "--grant-state-dir", dir.to_str().unwrap(), "--now", T0]);
    assert_eq!(absent["allowed"], true);
    assert_eq!(absent["grant"]["status"], "absent");
    let unlimited = run_ok(&[
        "grant-check",
        "--grant-state-dir",
        dir.to_str().unwrap(),
        "--grant-id",
        GRANT,
        "--now",
        T0,
    ]);
    assert_eq!(unlimited["allowed"], true);
    assert_eq!(unlimited["grant"]["status"], "unlimited");
    let after = fs::read(dir.join("grant-quota.json")).unwrap();
    assert_eq!(before, after, "no-grant/unlimited checks must not write state");
}

#[test]
fn grant_limit_is_counted_per_fixed_window() {
    let work = TempDir::new("count");
    let dir = work.path().join("grant");
    let registry = registry_fixture(work.path());
    init_grant(&dir, "enforce");
    let first = check_with_lease(&dir, &registry, "2", T1);
    let second = check_with_lease(&dir, &registry, "2", T2);
    assert_eq!(first["allowed"], true);
    assert_eq!(first["grant"]["used"], 1);
    assert_eq!(second["allowed"], true);
    assert_eq!(second["grant"]["used"], 2);
    let denied = check_with_lease(&dir, &registry, "2", T2);
    assert_eq!(denied["allowed"], false);
    assert_eq!(denied["code"], "E_RATE_LIMIT");
    assert_eq!(denied["grant"]["retry_after_ms"], Value::Null);
    assert_eq!(denied["retry_after_ms"], 58000);
    let report = run_ok(&["grant-report", "--grant-state-dir", dir.to_str().unwrap(), "--now", T2]);
    assert_eq!(report["counters"]["accepted"], 2);
    assert_eq!(report["counters"]["rejected"], 1);
    assert_eq!(report["buckets"][0]["used"], 2);
    assert_eq!(report["buckets"][0]["remaining"], 0);
}

#[test]
fn role_lease_missing_expired_and_fence_changed_fail_closed() {
    let work = TempDir::new("lease");
    let dir = work.path().join("grant");
    let registry = registry_fixture(work.path());
    init_grant(&dir, "enforce");
    let no_lease = run_ok(&[
        "grant-check",
        "--grant-state-dir",
        dir.to_str().unwrap(),
        "--grant-id",
        GRANT,
        "--grant-limit",
        "2",
        "--now",
        T1,
    ]);
    assert_eq!(no_lease["allowed"], false);
    assert_eq!(no_lease["reason"], "quota_role_lease_unavailable");
    let expired = run_ok(&[
        "grant-check",
        "--grant-state-dir",
        dir.to_str().unwrap(),
        "--grant-id",
        GRANT,
        "--grant-limit",
        "2",
        "--grant-role",
        "ops",
        "--registry-state-dir",
        registry.to_str().unwrap(),
        "--now",
        "2026-12-14T05:00:00.000Z",
    ]);
    assert_eq!(expired["allowed"], false);
    assert_eq!(expired["reason"], "quota_role_lease_expired");
    assert_eq!(check_with_lease(&dir, &registry, "2", T1)["allowed"], true);
    // A different reported lease view inside the same window is a fence change.
    let other_registry = work.path().join("registry2");
    mf_broker::registry::init_registry(other_registry.to_str().unwrap(), "win-a", T0).unwrap();
    let params = mf_broker::registry::Params {
        now: Some(T0.to_string()),
        role: Some("ops".to_string()),
        holder: Some("bob".to_string()),
        expected_epoch: Some(0),
        lease_id: Some("lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71".to_string()),
        topics: Some(vec!["task".to_string()]),
        ttl_ms: Some(600_000),
        ..Default::default()
    };
    mf_broker::registry::run_registry_op(other_registry.to_str().unwrap(), "lease-claim", &params)
        .unwrap();
    let fenced = check_with_lease(&dir, &other_registry, "2", T2);
    assert_eq!(fenced["allowed"], false);
    assert_eq!(fenced["reason"], "quota_role_fence_changed");
}

#[test]
fn observe_mode_never_denies_or_consumes() {
    let work = TempDir::new("observe");
    let dir = work.path().join("grant");
    let registry = registry_fixture(work.path());
    init_grant(&dir, "observe");
    for _ in 0..3 {
        let result = check_with_lease(&dir, &registry, "1", T1);
        assert_eq!(result["allowed"], true);
        assert_eq!(result["grant"]["status"], "observe");
    }
    let report = run_ok(&["grant-report", "--grant-state-dir", dir.to_str().unwrap(), "--now", T2]);
    assert_eq!(report["counters"]["accepted"], 0);
    assert_eq!(report["counters"]["would_deny"], 2);
    assert_eq!(report["buckets"].as_array().unwrap().len(), 1);
    assert_eq!(report["buckets"][0]["used"], 0);
    assert_eq!(report["buckets"][0]["shadow_used"], 1);
}

#[test]
fn live_lock_times_out_and_stale_lock_is_taken_over() {
    let work = TempDir::new("lock");
    let dir = work.path().join("grant");
    let registry = registry_fixture(work.path());
    init_grant(&dir, "enforce");
    let lock = dir.join("grant-quota.lock");
    fs::write(&lock, r#"{"pid":999999,"token":"held"}"#).unwrap();
    let (code, error) = run_error(&[
        "grant-check",
        "--grant-state-dir",
        dir.to_str().unwrap(),
        "--grant-id",
        GRANT,
        "--grant-limit",
        "2",
        "--grant-role",
        "ops",
        "--registry-state-dir",
        registry.to_str().unwrap(),
        "--now",
        T1,
        "--lock-timeout-ms",
        "60",
    ]);
    assert_eq!(code, 2);
    assert_eq!(error["error"]["reason"], "grant_quota_lock_timeout");
    assert!(lock.exists(), "live lock must not be removed");

    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(60);
    let metadata = fs::metadata(&lock).unwrap();
    let _ = metadata;
    filetime_set(&lock, old);
    let taken = run_ok(&[
        "grant-check",
        "--grant-state-dir",
        dir.to_str().unwrap(),
        "--grant-id",
        GRANT,
        "--grant-limit",
        "2",
        "--grant-role",
        "ops",
        "--registry-state-dir",
        registry.to_str().unwrap(),
        "--now",
        T1,
        "--lock-timeout-ms",
        "500",
        "--lock-stale-ms",
        "1000",
    ]);
    assert_eq!(taken["allowed"], true);
    assert!(!lock.exists(), "taken-over lock must be released");
}

fn filetime_set(path: &Path, _time: std::time::SystemTime) {
    // std has no portable mtime setter without a dependency; write an older
    // lock by touching with PowerShell on Windows / `touch -d` elsewhere.
    #[cfg(windows)]
    {
        let status = Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                &format!(
                    "$d=(Get-Date).AddSeconds(-60); (Get-Item '{}').LastWriteTime=$d",
                    path.display()
                ),
            ])
            .status()
            .expect("powershell");
        assert!(status.success());
    }
    #[cfg(not(windows))]
    {
        let status = Command::new("touch")
            .args(["-d", "60 seconds ago", path.to_str().unwrap()])
            .status()
            .expect("touch");
        assert!(status.success());
    }
}

#[test]
fn shared_config_is_explicitly_rejected_by_rust() {
    let work = TempDir::new("shared");
    let dir = work.path().join("grant");
    fs::create_dir_all(&dir).unwrap();
    let config = json!({
        "format": "mf-grant-quota-config/1",
        "mode": "enforce",
        "window_ms": 60000,
        "absent": "unlimited",
        "default_limit": null,
        "store": {"kind": "shared"},
        "shared": {"shard_count": 4, "lease_ttl_ms": 5000, "renew_ms": 1000, "reserve_block": 0, "lock_timeout_ms": 2000},
        "metrics": {"enabled": true}
    });
    let path = config_file(work.path(), &config);
    let (code, error) = run_error(&[
        "grant-init",
        "--grant-state-dir",
        dir.to_str().unwrap(),
        "--config",
        path.to_str().unwrap(),
        "--now",
        T0,
    ]);
    assert_eq!(code, 2);
    assert_eq!(error["error"]["code"], "E_POLICY");
    assert_eq!(error["error"]["reason"], "grant_quota_shared_not_implemented");
}

#[test]
fn partitioned_config_is_explicitly_rejected_by_rust() {
    let work = TempDir::new("partitioned");
    let dir = work.path().join("grant");
    fs::create_dir_all(&dir).unwrap();
    let config = json!({
        "format": "mf-grant-quota-config/1",
        "mode": "enforce",
        "window_ms": 60000,
        "absent": "unlimited",
        "default_limit": null,
        "store": {"kind": "partitioned"},
        "partition": {"broker_count": 4, "broker_index": 1},
        "metrics": {"enabled": true}
    });
    let path = config_file(work.path(), &config);
    let (code, error) = run_error(&[
        "grant-init",
        "--grant-state-dir",
        dir.to_str().unwrap(),
        "--config",
        path.to_str().unwrap(),
        "--now",
        T0,
    ]);
    assert_eq!(code, 2);
    assert_eq!(error["error"]["code"], "E_POLICY");
    assert_eq!(error["error"]["reason"], "grant_quota_partitioned_not_implemented");
}

#[test]
fn corrupt_state_fails_closed() {
    let work = TempDir::new("corrupt");
    let dir = work.path().join("grant");
    init_grant(&dir, "enforce");
    fs::write(dir.join("grant-quota.json"), "{not json").unwrap();
    let (code, error) = run_error(&[
        "grant-check",
        "--grant-state-dir",
        dir.to_str().unwrap(),
        "--grant-id",
        GRANT,
        "--grant-limit",
        "2",
        "--now",
        T0,
    ]);
    assert_eq!(code, 2);
    assert_eq!(error["error"]["code"], "E_UNAVAILABLE");
    assert_eq!(error["error"]["reason"], "grant_quota_state_corrupt");
}

#[test]
fn cli_exit_codes_distinguish_decision_from_usage() {
    let work = TempDir::new("exit");
    let dir = work.path().join("grant");
    init_grant(&dir, "enforce");
    let empty = work.path().join("empty");
    fs::create_dir_all(&empty).unwrap();
    let (code, error) = run_error(&[
        "grant-check",
        "--grant-state-dir",
        empty.to_str().unwrap(),
        "--grant-id",
        GRANT,
        "--grant-limit",
        "2",
        "--now",
        T0,
    ]);
    assert_eq!(code, 2);
    assert_eq!(error["error"]["reason"], "grant_quota_config_not_found");
    let output = run(&["grant-check", "--grant-state-dir", dir.to_str().unwrap(), "--bogus-flag", "1"]);
    assert_eq!(output.status.code(), Some(3));
}
