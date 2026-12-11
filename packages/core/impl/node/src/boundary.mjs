// P1 realm boundary guard (pure configuration checks).
//
// This file MUST NOT read the Windows mailbox, owner.json, roleOwners, or any
// credential file. It validates path/mode/source strings supplied by the caller
// and returns policy violations. Live statfs/ACL/socket checks belong to P3.

const REALM_RE = /^[a-z][a-z0-9-]{2,31}$/;
const PLATFORMS = ["wsl", "windows", "linux", "macos"];
const FS_BY_PLATFORM = {
  wsl: ["ext4"],
  windows: ["ntfs", "refs"],
  linux: ["ext4", "xfs", "btrfs", "zfs"],
  macos: ["apfs"],
};
const FORBIDDEN_FS = ["9p", "drvfs", "cifs", "nfs", "smb"];
const CONTROL_RE = /[\u0000-\u001f\u007f]/;

function normalize(p) {
  return String(p ?? "").replace(/\\/g, "/");
}

function isPosixAbsolute(p) {
  return p.startsWith("/") && !p.startsWith("//");
}

function isWindowsAbsolute(p) {
  return /^[A-Za-z]:\//.test(normalize(p));
}

function isWindowsShare(p) {
  const n = normalize(p);
  return n.startsWith("//") || n.startsWith("\\\\");
}

function isWslShare(p) {
  const n = normalize(p).toLowerCase();
  return n.startsWith("//wsl$") || n.startsWith("//?/") || n.includes("//wsl$");
}

function isMntDrive(p) {
  return /^\/mnt\/[a-z](\/|$)/i.test(normalize(p));
}

function hasV1Artifact(p) {
  const n = normalize(p).toLowerCase();
  return (
    n.includes(".session-mailbox") ||
    n.includes("owner.json") ||
    n.includes("roleowners") ||
    n.includes(".credentials.yaml")
  );
}

function parseMode(s) {
  if (typeof s !== "string" || !/^0[0-7]{3}$/.test(s)) return null;
  return Number.parseInt(s, 8);
}

function violation(rule, detail) {
  return { rule, code: "E_POLICY", detail };
}

function check(rule, ok, detail) {
  return { rule, ok: Boolean(ok), detail };
}

export function validateConfigShape(config) {
  if (config === null || typeof config !== "object" || Array.isArray(config)) {
    return "config must be an object";
  }
  if (typeof config.realm_id !== "string" || !REALM_RE.test(config.realm_id)) {
    return "invalid realm_id";
  }
  if (!PLATFORMS.includes(config.platform)) return "invalid platform";
  for (const key of ["store_path", "fs_type", "dir_mode", "file_mode"]) {
    if (typeof config[key] !== "string" || config[key].length === 0) return `invalid ${key}`;
  }
  if (!FS_BY_PLATFORM[config.platform].concat(FORBIDDEN_FS).includes(config.fs_type)) {
    return "invalid fs_type for platform";
  }
  if (!parseMode(config.dir_mode)) return "invalid dir_mode";
  if (!parseMode(config.file_mode)) return "invalid file_mode";
  if (typeof config.shared_windows_mailbox !== "boolean") return "invalid shared_windows_mailbox";
  if (typeof config.shared_role_registry !== "boolean") return "invalid shared_role_registry";
  if (!["none", "os-keystore", "file", "windows-dpapi", "windows-credentials-yaml"].includes(config.credential_source)) {
    return "invalid credential_source";
  }
  if (
    config.credential_path !== null &&
    config.credential_path !== undefined &&
    typeof config.credential_path !== "string"
  ) {
    return "invalid credential_path";
  }
  if (config.v1_mailbox_path !== null && config.v1_mailbox_path !== undefined && typeof config.v1_mailbox_path !== "string") {
    return "invalid v1_mailbox_path";
  }
  if (config.backup_path !== null && config.backup_path !== undefined && typeof config.backup_path !== "string") {
    return "invalid backup_path";
  }
  if (config.listen === null || typeof config.listen !== "object" || Array.isArray(config.listen)) {
    return "invalid listen";
  }
  if (!["unix", "pipe", "loopback", "public"].includes(config.listen.kind)) {
    return "invalid listen.kind";
  }
  if (config.listen.address !== null && config.listen.address !== undefined && typeof config.listen.address !== "string") {
    return "invalid listen.address";
  }
  if (!["none", "coarse", "full"].includes(config.cross_realm_presence)) {
    return "invalid cross_realm_presence";
  }
  return null;
}

export function checkBoundary(config) {
  const shape = validateConfigShape(config);
  if (shape) return { error: { code: "E_PROTO", message: shape } };

  const checks = [];
  const violations = [];
  const add = (rule, ok, detail) => {
    checks.push(check(rule, ok, detail));
    if (!ok) violations.push(violation(rule, detail));
  };

  const platform = config.platform;
  const store = normalize(config.store_path);
  const backup = config.backup_path === null || config.backup_path === undefined ? null : normalize(config.backup_path);
  const listen = config.listen;

  // W1: store filesystem/path.
  {
    let ok = true;
    let detail = "ok";
    if (CONTROL_RE.test(store)) {
      ok = false;
      detail = "store_path contains control characters";
    } else if (platform === "windows") {
      if (!isWindowsAbsolute(store)) {
        ok = false;
        detail = "Windows store must be an absolute local drive path";
      } else if (isWindowsShare(store)) {
        ok = false;
        detail = "Windows store must not be a UNC share";
      }
    } else {
      if (!isPosixAbsolute(store)) {
        ok = false;
        detail = "POSIX store must be an absolute path";
      } else if (isMntDrive(store)) {
        ok = false;
        detail = "store must not be under /mnt/<drive>";
      } else if (isWslShare(store)) {
        ok = false;
        detail = "store must not be under //wsl$";
      }
    }
    if (ok && FORBIDDEN_FS.includes(config.fs_type)) {
      ok = false;
      detail = `forbidden filesystem type: ${config.fs_type}`;
    }
    if (ok && platform === "wsl" && config.fs_type !== "ext4") {
      ok = false;
      detail = "WSL store must be ext4";
    }
    add("W1", ok, detail);
  }

  // W2: no shared Windows mailbox / v1 artifacts.
  {
    let ok = true;
    let detail = "ok";
    if (config.shared_windows_mailbox) {
      ok = false;
      detail = "shared_windows_mailbox must be false";
    } else if (config.v1_mailbox_path !== null && config.v1_mailbox_path !== undefined) {
      ok = false;
      detail = "v1 mailbox must not be configured as a shared v2 store";
    } else if (hasV1Artifact(store)) {
      ok = false;
      detail = "store path references a v1 mailbox/roster artifact";
    }
    add("W2", ok, detail);
  }

  // W3: no Windows credentials in a WSL/Linux realm.
  {
    let ok = true;
    let detail = "ok";
    const source = config.credential_source;
    const credPath = config.credential_path === null || config.credential_path === undefined ? null : normalize(config.credential_path);
    if (platform !== "windows") {
      if (source === "windows-dpapi" || source === "windows-credentials-yaml") {
        ok = false;
        detail = `${source} is a Windows credential source`;
      } else if (source === "file" && credPath && (isMntDrive(credPath) || isWindowsAbsolute(credPath) || isWslShare(credPath))) {
        ok = false;
        detail = "credential file must be POSIX-local, not a Windows path/share";
      }
    } else if (source === "windows-credentials-yaml") {
      ok = false;
      detail = "model .credentials.yaml is not an identity key store";
    }
    if (ok && credPath && hasV1Artifact(credPath)) {
      ok = false;
      detail = "credential path references a v1 credential artifact";
    }
    add("W3", ok, detail);
  }

  // W4: independent role namespace.
  add("W4", !config.shared_role_registry, "shared_role_registry must be false");

  // W5: no public listener on WSL/Linux/macOS.
  {
    let ok = true;
    let detail = "ok";
    const allowed = platform === "windows" ? ["pipe", "loopback"] : ["unix", "loopback"];
    if (!allowed.includes(listen.kind)) {
      ok = false;
      detail = `${platform} listener must be one of ${allowed.join("/")}`;
    }
    const addr = String(listen.address ?? "").toLowerCase();
    if (ok && (addr === "0.0.0.0" || addr === "::" || addr === "[::]" || addr.startsWith("0.0.0.0:"))) {
      ok = false;
      detail = "wildcard/public listen address";
    }
    if (ok && listen.kind === "loopback" && addr && !["127.0.0.1", "::1", "localhost"].some((a) => addr === a || addr.startsWith(`${a}:`))) {
      ok = false;
      detail = "loopback listener must bind 127.0.0.1/::1/localhost";
    }
    add("W5", ok, detail);
  }

  // W6: presence exposure.
  add("W6", config.cross_realm_presence !== "full", "cross_realm_presence must be none or coarse");

  // W7: backup/export path.
  {
    let ok = true;
    let detail = "ok";
    if (backup) {
      if (platform === "windows") {
        if (!isWindowsAbsolute(backup) || isWindowsShare(backup)) {
          ok = false;
          detail = "Windows backup must be an absolute local drive path";
        }
      } else if (!isPosixAbsolute(backup) || isMntDrive(backup) || isWslShare(backup)) {
        ok = false;
        detail = "backup must be POSIX-local, not /mnt or a Windows share";
      }
    }
    add("W7", ok, detail);
  }

  // P1: modes.
  {
    const dir = parseMode(config.dir_mode);
    const file = parseMode(config.file_mode);
    const dirOk = dir !== null && (dir & 0o077) === 0 && (dir & 0o700) === 0o700;
    const fileOk = file !== null && (file & 0o077) === 0 && (file & 0o600) === 0o600;
    add("P1", dirOk && fileOk, `dir_mode=${config.dir_mode}, file_mode=${config.file_mode}; expected 0700/0600-style owner-only modes`);
  }

  // P2: realm id (shape already checked).
  add("P2", REALM_RE.test(config.realm_id), "realm_id grammar");

  return { ok: violations.length === 0, checks, violations };
}
