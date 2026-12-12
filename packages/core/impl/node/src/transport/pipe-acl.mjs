// Windows named-pipe DACL hardening for the Node reference implementation.
//
// Node's `net` binding creates a named pipe through libuv with the process
// default DACL, which on a normal Windows host grants Everyone and ANONYMOUS
// LOGON read access. Node has no public API for the pipe's SECURITY_ATTRIBUTES,
// so this module tightens the already-created pipe with the built-in icacls
// tool: it removes the broad/well-known SIDs, disables inheritance, and grants
// full control only to the current user and LOCAL SYSTEM. It fails closed if
// the ACL cannot be applied.
//
// Limitation, stated rather than hidden: the pipe exists for the short window
// between listen() and the icacls call. The Node named-pipe binding is a P2
// test/local transport; the production binding and its atomic creation remain a
// separate decision. The Go implementation passes a security descriptor to
// CreateNamedPipeW and has no such window.

import { execFileSync } from "node:child_process";

const SYSTEM_SID = "S-1-5-18";
// Well-known SIDs that must not appear in the hardened DACL: Everyone,
// ANONYMOUS LOGON, BUILTIN\Users, BUILTIN\Administrators, Authenticated Users.
const BROAD_SIDS = ["S-1-1-0", "S-1-5-7", "S-1-5-32-545", "S-1-5-32-544", "S-1-5-11"];

function run(program, args) {
  try {
    return execFileSync(program, args, {
      encoding: "utf8",
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch (err) {
    const detail = (err.stderr || err.message || "").toString().trim();
    throw new Error(`${program} ${args.join(" ")} failed: ${detail}`);
  }
}

export function currentWindowsUserSid() {
  const output = run("whoami.exe", ["/user", "/fo", "csv", "/nh"]);
  const match = output.match(/S-1-\d+(?:-\d+)+/);
  if (!match) {
    throw new Error(`cannot determine the current Windows user SID from whoami output: ${output.trim()}`);
  }
  return match[0];
}

// Build the icacls argument vector for a protected DACL. Exported so the
// non-SYSTEM branch can be unit-tested even when the test process runs as
// SYSTEM. `userSid` must be an SDDL SID string such as S-1-5-21-...-1001.
export function namedPipeAclArgs(pipePath, userSid) {
  if (typeof userSid !== "string" || !/^S-1-\d+(?:-\d+)+$/.test(userSid)) {
    throw new Error(`invalid Windows user SID: ${JSON.stringify(userSid)}`);
  }
  const remove = BROAD_SIDS.filter((sid) => sid !== userSid && sid !== SYSTEM_SID);
  const grant = userSid === SYSTEM_SID ? [`*${SYSTEM_SID}:(F)`] : [`*${userSid}:(F)`, `*${SYSTEM_SID}:(F)`];
  const args = [pipePath, "/inheritance:r"];
  if (remove.length > 0) args.push("/remove:g", ...remove.map((sid) => `*${sid}`));
  args.push("/grant:r", ...grant);
  return args;
}

// Apply the restrictive DACL to the named pipe at `pipePath`
// (for example \\.\pipe\mf-example). Throws when icacls is unavailable or
// reports failure; callers must close the listener instead of serving a pipe
// with the default DACL.
export function hardenNamedPipeAcl(pipePath) {
  if (process.platform !== "win32") {
    throw new Error("named-pipe ACL hardening is Windows-only");
  }
  const userSid = currentWindowsUserSid();
  run("icacls.exe", namedPipeAclArgs(pipePath, userSid));
}

// Read the pipe SDDL for tests/evidence. Uses Windows PowerShell, which is
// present on supported Windows hosts; this is not called on the serving path.
export async function namedPipeSddl(pipePath) {
  const escaped = pipePath.replace(/'/g, "''");
  const script =
    `$env:PSModulePath='C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\Modules'; ` +
    `Import-Module Microsoft.PowerShell.Security; (Get-Acl -LiteralPath '${escaped}').Sddl`;
  let lastError = null;
  // Reading the ACL consumes one pending pipe instance, and the accept loop
  // publishes the next one asynchronously; retry briefly instead of racing it.
  for (let attempt = 0; attempt < 40; attempt++) {
    try {
      const output = run("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script]);
      const sddl = output.trim();
      if (sddl.length > 0) return sddl;
    } catch (err) {
      lastError = err;
    }
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  if (lastError) throw lastError;
  throw new Error(`Get-Acl returned an empty SDDL for ${pipePath}`);
}
