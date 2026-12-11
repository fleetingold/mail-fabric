// P1 realm boundary guard (pure configuration checks). No mailbox, roster or
// credential file is read. Live statfs/ACL/socket checks are P3.

use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, Clone)]
pub struct Listen {
    pub kind: String,
    #[serde(default)]
    pub address: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Config {
    pub realm_id: String,
    pub platform: String,
    pub store_path: String,
    pub fs_type: String,
    pub dir_mode: String,
    pub file_mode: String,
    pub shared_windows_mailbox: bool,
    pub shared_role_registry: bool,
    #[serde(default)]
    pub v1_mailbox_path: Option<String>,
    pub credential_source: String,
    #[serde(default)]
    pub credential_path: Option<String>,
    pub listen: Listen,
    #[serde(default)]
    pub backup_path: Option<String>,
    pub cross_realm_presence: String,
}

#[derive(Debug, Serialize)]
pub struct Check {
    pub rule: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct Violation {
    pub rule: String,
    pub code: String,
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct ResultData {
    pub ok: bool,
    pub checks: Vec<Check>,
    pub violations: Vec<Violation>,
}

fn normalize(p: &str) -> String {
    p.replace('\\', "/")
}

fn realm_ok(s: &str) -> bool {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() < 3 || chars.len() > 32 {
        return false;
    }
    let first = chars[0];
    if !first.is_ascii_lowercase() {
        return false;
    }
    chars[1..]
        .iter()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-')
}

fn is_posix_absolute(p: &str) -> bool {
    p.starts_with('/') && !p.starts_with("//") && p.len() > 1
}

fn is_windows_absolute(p: &str) -> bool {
    let n = normalize(p);
    let b = n.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'/'
}

fn is_windows_share(p: &str) -> bool {
    let n = normalize(p);
    n.starts_with("//")
}

fn is_wsl_share(p: &str) -> bool {
    let n = normalize(p).to_lowercase();
    n.starts_with("//wsl$") || n.starts_with("//?/") || n.contains("//wsl$")
}

fn is_mnt_drive(p: &str) -> bool {
    let n = normalize(p);
    if !n.starts_with("/mnt/") {
        return false;
    }
    let rest = &n[5..];
    let mut chars = rest.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() => match chars.next() {
            None | Some('/') => true,
            _ => false,
        },
        _ => false,
    }
}

fn has_v1_artifact(p: &str) -> bool {
    let n = normalize(p).to_lowercase();
    n.contains(".session-mailbox")
        || n.contains("owner.json")
        || n.contains("roleowners")
        || n.contains(".credentials.yaml")
}

fn parse_mode(s: &str) -> Option<u32> {
    let b = s.as_bytes();
    if b.len() != 4 || b[0] != b'0' || !b[1..].iter().all(|c| (b'0'..=b'7').contains(c)) {
        return None;
    }
    u32::from_str_radix(s, 8).ok()
}

fn fs_ok(platform: &str, fs: &str) -> bool {
    let allowed: &[&str] = match platform {
        "wsl" => &["ext4"],
        "windows" => &["ntfs", "refs"],
        "linux" => &["ext4", "xfs", "btrfs", "zfs"],
        "macos" => &["apfs"],
        _ => &[],
    };
    allowed.contains(&fs) || matches!(fs, "9p" | "drvfs" | "cifs" | "nfs" | "smb")
}

fn validate_shape(c: &Config) -> Result<(), String> {
    if !realm_ok(&c.realm_id) {
        return Err("invalid realm_id".into());
    }
    if !matches!(c.platform.as_str(), "wsl" | "windows" | "linux" | "macos") {
        return Err("invalid platform".into());
    }
    if c.store_path.is_empty() || c.fs_type.is_empty() {
        return Err("store_path and fs_type are required".into());
    }
    if !fs_ok(&c.platform, &c.fs_type) {
        return Err("invalid fs_type for platform".into());
    }
    if parse_mode(&c.dir_mode).is_none() {
        return Err("invalid dir_mode".into());
    }
    if parse_mode(&c.file_mode).is_none() {
        return Err("invalid file_mode".into());
    }
    if !matches!(
        c.credential_source.as_str(),
        "none" | "os-keystore" | "file" | "windows-dpapi" | "windows-credentials-yaml"
    ) {
        return Err("invalid credential_source".into());
    }
    if !matches!(c.listen.kind.as_str(), "unix" | "pipe" | "loopback" | "public") {
        return Err("invalid listen.kind".into());
    }
    if !matches!(c.cross_realm_presence.as_str(), "none" | "coarse" | "full") {
        return Err("invalid cross_realm_presence".into());
    }
    Ok(())
}

fn add(
    checks: &mut Vec<Check>,
    violations: &mut Vec<Violation>,
    rule: &'static str,
    ok: bool,
    detail: String,
) {
    checks.push(Check {
        rule: rule.to_string(),
        ok,
        detail: detail.clone(),
    });
    if !ok {
        violations.push(Violation {
            rule: rule.to_string(),
            code: "E_POLICY".to_string(),
            detail,
        });
    }
}

pub fn check_config(c: &Config) -> Result<ResultData, String> {
    validate_shape(c)?;
    let mut checks = Vec::new();
    let mut violations = Vec::new();
    let platform = c.platform.as_str();
    let store = normalize(&c.store_path);
    let backup = c.backup_path.as_ref().map(|p| normalize(p)).unwrap_or_default();
    let cred_path = c.credential_path.as_ref().map(|p| normalize(p)).unwrap_or_default();

    // W1: store path/filesystem.
    {
        let (mut ok, mut detail) = (true, "ok".to_string());
        if platform == "windows" {
            if !is_windows_absolute(&store) {
                ok = false;
                detail = "Windows store must be an absolute local drive path".into();
            } else if is_windows_share(&store) {
                ok = false;
                detail = "Windows store must not be a UNC share".into();
            }
        } else if !is_posix_absolute(&store) {
            ok = false;
            detail = "POSIX store must be an absolute path".into();
        } else if is_mnt_drive(&store) {
            ok = false;
            detail = "store must not be under /mnt/<drive>".into();
        } else if is_wsl_share(&store) {
            ok = false;
            detail = "store must not be under //wsl$".into();
        }
        if ok && matches!(c.fs_type.as_str(), "9p" | "drvfs" | "cifs" | "nfs" | "smb") {
            ok = false;
            detail = format!("forbidden filesystem type: {}", c.fs_type);
        }
        if ok && platform == "wsl" && c.fs_type != "ext4" {
            ok = false;
            detail = "WSL store must be ext4".into();
        }
        add(&mut checks, &mut violations, "W1", ok, detail);
    }

    // W2: no shared Windows mailbox / v1 artifact.
    {
        let mut ok = true;
        let mut detail = "ok".to_string();
        if c.shared_windows_mailbox {
            ok = false;
            detail = "shared_windows_mailbox must be false".into();
        } else if c.v1_mailbox_path.is_some() {
            ok = false;
            detail = "v1 mailbox must not be configured as a shared v2 store".into();
        } else if has_v1_artifact(&store) {
            ok = false;
            detail = "store path references a v1 mailbox/roster artifact".into();
        }
        add(&mut checks, &mut violations, "W2", ok, detail);
    }

    // W3: no Windows credentials outside Windows.
    {
        let mut ok = true;
        let mut detail = "ok".to_string();
        if platform != "windows" {
            if c.credential_source == "windows-dpapi" || c.credential_source == "windows-credentials-yaml" {
                ok = false;
                detail = format!("{} is a Windows credential source", c.credential_source);
            } else if c.credential_source == "file"
                && !cred_path.is_empty()
                && (is_mnt_drive(&cred_path) || is_windows_absolute(&cred_path) || is_wsl_share(&cred_path))
            {
                ok = false;
                detail = "credential file must be POSIX-local, not a Windows path/share".into();
            }
        } else if c.credential_source == "windows-credentials-yaml" {
            ok = false;
            detail = "model .credentials.yaml is not an identity key store".into();
        }
        if ok && !cred_path.is_empty() && has_v1_artifact(&cred_path) {
            ok = false;
            detail = "credential path references a v1 credential artifact".into();
        }
        add(&mut checks, &mut violations, "W3", ok, detail);
    }

    // W4: independent role namespace.
    add(
        &mut checks,
        &mut violations,
        "W4",
        !c.shared_role_registry,
        "shared_role_registry must be false".into(),
    );

    // W5: listener exposure.
    {
        let mut ok = true;
        let mut detail = "ok".to_string();
        let allowed: &[&str] = if platform == "windows" {
            &["pipe", "loopback"]
        } else {
            &["unix", "loopback"]
        };
        if !allowed.contains(&c.listen.kind.as_str()) {
            ok = false;
            detail = format!("{} listener must be one of {}", platform, allowed.join("/"));
        }
        let addr = c.listen.address.as_ref().map(|a| a.to_lowercase()).unwrap_or_default();
        if ok && (addr == "0.0.0.0" || addr == "::" || addr == "[::]" || addr.starts_with("0.0.0.0:")) {
            ok = false;
            detail = "wildcard/public listen address".into();
        }
        if ok && c.listen.kind == "loopback" && !addr.is_empty() {
            let loopback = addr.starts_with("127.0.0.1")
                || addr.starts_with("::1")
                || addr.starts_with("localhost");
            if !loopback {
                ok = false;
                detail = "loopback listener must bind 127.0.0.1/::1/localhost".into();
            }
        }
        add(&mut checks, &mut violations, "W5", ok, detail);
    }

    // W6: presence exposure.
    add(
        &mut checks,
        &mut violations,
        "W6",
        c.cross_realm_presence != "full",
        "cross_realm_presence must be none or coarse".into(),
    );

    // W7: backup path.
    {
        let mut ok = true;
        let mut detail = "ok".to_string();
        if !backup.is_empty() {
            if platform == "windows" {
                if !is_windows_absolute(&backup) || is_windows_share(&backup) {
                    ok = false;
                    detail = "Windows backup must be an absolute local drive path".into();
                }
            } else if !is_posix_absolute(&backup) || is_mnt_drive(&backup) || is_wsl_share(&backup) {
                ok = false;
                detail = "backup must be POSIX-local, not /mnt or a Windows share".into();
            }
        }
        add(&mut checks, &mut violations, "W7", ok, detail);
    }

    // P1: modes.
    {
        let dir = parse_mode(&c.dir_mode);
        let file = parse_mode(&c.file_mode);
        let ok = match (dir, file) {
            (Some(d), Some(f)) => {
                (d & 0o077) == 0
                    && (d & 0o700) == 0o700
                    && (f & 0o077) == 0
                    && (f & 0o600) == 0o600
            }
            _ => false,
        };
        add(
            &mut checks,
            &mut violations,
            "P1",
            ok,
            format!("dir_mode={}, file_mode={}", c.dir_mode, c.file_mode),
        );
    }

    // P2: realm id.
    add(
        &mut checks,
        &mut violations,
        "P2",
        realm_ok(&c.realm_id),
        "realm_id grammar".into(),
    );

    Ok(ResultData {
        ok: violations.is_empty(),
        checks,
        violations,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_wsl() -> Config {
        Config {
            realm_id: "wsl-b".into(),
            platform: "wsl".into(),
            store_path: "/home/agent/.local/share/mf/wsl-b".into(),
            fs_type: "ext4".into(),
            dir_mode: "0700".into(),
            file_mode: "0600".into(),
            shared_windows_mailbox: false,
            shared_role_registry: false,
            v1_mailbox_path: None,
            credential_source: "none".into(),
            credential_path: None,
            listen: Listen {
                kind: "unix".into(),
                address: Some("/run/user/1000/mf/wsl-b.sock".into()),
            },
            backup_path: Some("/home/agent/.local/state/mf/backup".into()),
            cross_realm_presence: "coarse".into(),
        }
    }

    #[test]
    fn valid_wsl_passes() {
        let result = check_config(&valid_wsl()).unwrap();
        assert!(result.ok, "violations: {:?}", result.violations);
    }

    #[test]
    fn mnt_c_store_rejected() {
        let mut c = valid_wsl();
        c.store_path = "/mnt/c/Users/USER/AppData/Local/mf/wsl-b".into();
        let result = check_config(&c).unwrap();
        assert!(!result.ok);
        assert!(result.violations.iter().any(|v| v.rule == "W1"));
    }

    #[test]
    fn shared_role_registry_rejected() {
        let mut c = valid_wsl();
        c.shared_role_registry = true;
        let result = check_config(&c).unwrap();
        assert!(!result.ok);
        assert!(result.violations.iter().any(|v| v.rule == "W4"));
    }
}
