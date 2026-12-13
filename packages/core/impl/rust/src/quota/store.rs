// Quota store I/O: strict reads, atomic writes (temp + fsync + rename) and the
// cross-process `quota.lock` (create_new, stale takeover, token-checked
// release). Mirrors the Node/Go local store without a distributed lock.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::quota::config::{parse_config, serialize_config, Config};
use crate::quota::state::{parse_state, serialize_state, State};
use crate::quota::{
    path_detail, retry_detail, unavailable, QuotaError, CONFIG_FILE, LOCK_FILE,
    QUOTA_FILE,
};
use crate::registry::json::J;

pub fn config_path(state_dir: &str) -> PathBuf {
    Path::new(state_dir).join(CONFIG_FILE)
}

pub fn quota_path(state_dir: &str) -> PathBuf {
    Path::new(state_dir).join(QUOTA_FILE)
}

pub fn lock_path(state_dir: &str) -> PathBuf {
    Path::new(state_dir).join(LOCK_FILE)
}

pub fn quota_exists(state_dir: &str) -> bool {
    quota_path(state_dir).exists()
}

pub fn config_exists(state_dir: &str) -> bool {
    config_path(state_dir).exists()
}

/// Read and validate `quota-config.json`. Missing is fail-closed
/// `E_UNAVAILABLE/quota_config_not_found`; invalid content is
/// `E_POLICY/quota_config_invalid`.
pub fn load_config(state_dir: &str) -> Result<Config, QuotaError> {
    if state_dir.is_empty() {
        return Err(crate::quota::protocol(
            "invalid_state_dir",
            "quota state directory is required",
        ));
    }
    let file = config_path(state_dir);
    let raw = match fs::read(&file) {
        Ok(raw) => raw,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Err(unavailable(
                "quota_config_not_found",
                "quota config is not initialized",
                Some(path_detail(&file.to_string_lossy())),
            ))
        }
        Err(_) => {
            return Err(unavailable(
                "quota_store_unavailable",
                "quota config cannot be read",
                None,
            ))
        }
    };
    parse_config(&raw)
}

/// Read and validate `quota.json`. Missing is fail-closed
/// `E_UNAVAILABLE/quota_not_initialized`; corrupt content is
/// `E_UNAVAILABLE/quota_state_corrupt`.
pub fn load_quota(state_dir: &str) -> Result<State, QuotaError> {
    if state_dir.is_empty() {
        return Err(crate::quota::protocol(
            "invalid_state_dir",
            "quota state directory is required",
        ));
    }
    let file = quota_path(state_dir);
    let raw = match fs::read(&file) {
        Ok(raw) => raw,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Err(unavailable(
                "quota_not_initialized",
                "quota store is not initialized",
                Some(path_detail(&file.to_string_lossy())),
            ))
        }
        Err(_) => {
            return Err(unavailable(
                "quota_store_unavailable",
                "quota state cannot be read",
                None,
            ))
        }
    };
    let value = crate::quota::config::parse_json(&raw, false)?;
    parse_state(&value)
}

pub fn save_config(state_dir: &str, config: &Config) -> Result<(), QuotaError> {
    atomic_write_json(&config_path(state_dir), &serialize_config(config))
}

pub fn save_quota(state_dir: &str, state: &State) -> Result<(), QuotaError> {
    atomic_write_json(&quota_path(state_dir), &serialize_state(state))
}

fn write_failed(error: impl std::fmt::Display) -> QuotaError {
    unavailable(
        "quota_store_unavailable",
        format!("quota store cannot be written: {error}"),
        None,
    )
}

fn set_dir_mode(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
}

pub(crate) fn atomic_write_json(file: &Path, value: &J) -> Result<(), QuotaError> {
    let dir = match file.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.to_path_buf(),
        _ => PathBuf::from("."),
    };
    if let Err(error) = fs::create_dir_all(&dir) {
        return Err(write_failed(error));
    }
    set_dir_mode(&dir);
    let mut suffix = [0u8; 6];
    if getrandom::getrandom(&mut suffix).is_err() {
        return Err(write_failed("random suffix unavailable"));
    }
    let temporary = dir.join(format!(
        ".{}.{}.{}.tmp",
        file.file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "quota".to_string()),
        process::id(),
        hex(&suffix)
    ));
    let data = format!("{}\n", value.pretty());
    let result = write_atomic(&temporary, file, &data);
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
        return Err(write_failed(result.unwrap_err()));
    }
    Ok(())
}

fn write_atomic(temporary: &Path, file: &Path, data: &str) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut handle: File = options.open(temporary)?;
    handle.write_all(data.as_bytes())?;
    handle.sync_all()?;
    drop(handle);
    fs::rename(temporary, file)?;
    fsync_directory(file.parent());
    Ok(())
}

fn fsync_directory(dir: Option<&Path>) {
    let Some(dir) = dir else {
        return;
    };
    if let Ok(handle) = File::open(dir) {
        let _ = handle.sync_all();
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn system_time_ms(value: Result<SystemTime, std::io::Error>) -> Option<i64> {
    match value {
        Ok(time) => match time.duration_since(UNIX_EPOCH) {
            Ok(duration) => Some(duration.as_millis() as i64),
            Err(error) => Some(-(error.duration().as_millis() as i64)),
        },
        Err(_) => None,
    }
}

fn random_token() -> Result<String, QuotaError> {
    let mut raw = [0u8; 16];
    getrandom::getrandom(&mut raw).map_err(|_| {
        unavailable(
            "quota_lock_unavailable",
            "quota lock cannot be created",
            None,
        )
    })?;
    Ok(hex(&raw))
}

/// Exclusive lock guard; releasing checks that the file still carries our token.
pub struct LockGuard {
    file: PathBuf,
    token: String,
}

impl LockGuard {
    pub fn release(&mut self) {
        let raw = match fs::read_to_string(&self.file) {
            Ok(raw) => raw,
            Err(_) => return,
        };
        let parsed: serde_json::Value = match serde_json::from_str(&raw) {
            Ok(value) => value,
            Err(_) => return,
        };
        if parsed["token"].as_str() == Some(self.token.as_str()) {
            let _ = fs::remove_file(&self.file);
        }
    }
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        self.release();
    }
}

/// Acquire `quota.lock` with `create_new`, stale takeover and a bounded wait.
pub fn acquire_lock(
    state_dir: &str,
    timeout_ms: i64,
    stale_ms: i64,
) -> Result<LockGuard, QuotaError> {
    acquire_lock_at(
        &lock_path(state_dir),
        timeout_ms,
        stale_ms,
        "quota_lock_timeout",
        "quota_lock_unavailable",
    )
}

/// Acquire an arbitrary lock file with quota-style stale takeover. The caller
/// supplies the frozen reason strings so the grant layer can keep its own
/// `grant_quota_lock_*` vocabulary.
pub(crate) fn acquire_lock_at(
    file: &Path,
    timeout_ms: i64,
    stale_ms: i64,
    timeout_reason: &'static str,
    unavailable_reason: &'static str,
) -> Result<LockGuard, QuotaError> {
    let started = Instant::now();
    let token = random_token()?;
    loop {
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(file)
        {
            Ok(mut handle) => {
                let payload = format!(
                    "{{\"pid\":{},\"token\":\"{}\",\"at\":\"{}\"}}\n",
                    process::id(),
                    token,
                    crate::quota::now_timestamp()
                );
                if handle.write_all(payload.as_bytes()).is_err() || handle.sync_all().is_err() {
                    let _ = fs::remove_file(file);
                    return Err(unavailable(
                        unavailable_reason,
                        "lock cannot be created",
                        None,
                    ));
                }
                return Ok(LockGuard {
                    file: file.to_path_buf(),
                    token,
                });
            }
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                let metadata = match fs::metadata(file) {
                    Ok(metadata) => metadata,
                    Err(error) if error.kind() == ErrorKind::NotFound => continue,
                    Err(_) => {
                        return Err(unavailable(
                            unavailable_reason,
                            "lock cannot be inspected",
                            Some(path_detail(&file.to_string_lossy())),
                        ))
                    }
                };
                let Some(modified) = system_time_ms(metadata.modified()) else {
                    return Err(unavailable(
                        unavailable_reason,
                        "lock cannot be inspected",
                        Some(path_detail(&file.to_string_lossy())),
                    ));
                };
                let now = crate::transport::json::now_ms();
                if now - modified > stale_ms {
                    let _ = fs::remove_file(file);
                    continue;
                }
                if started.elapsed().as_millis() as i64 >= timeout_ms {
                    return Err(unavailable(
                        timeout_reason,
                        "lock is held by another process",
                        Some(retry_detail(100)),
                    ));
                }
                std::thread::sleep(Duration::from_millis(crate::quota::LOCK_RETRY_MS));
            }
            Err(_) => {
                return Err(unavailable(
                    unavailable_reason,
                    "lock cannot be created",
                    Some(path_detail(&file.to_string_lossy())),
                ))
            }
        }
    }
}
