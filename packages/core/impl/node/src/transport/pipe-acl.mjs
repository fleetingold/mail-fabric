// Windows named-pipe DACL hardening for the Node reference implementation.
//
// Node's `net` binding creates the pipe through libuv with the process default
// DACL. That default is token-dependent and can contain ACEs the service does
// not want: on a SYSTEM token it was observed with Everyone and ANONYMOUS LOGON
// read access; on an interactive user token it can contain the dynamic
// logon-session SID (S-1-5-5-x-y) in addition to Administrators and SYSTEM. A
// fixed remove-list is therefore not enough, and post-listen `icacls`/`Get-Acl`
// failed with error 87 for a non-elevated user whose default DACL did not grant
// WRITE_DAC.
//
// Node has no public API for a pipe's SECURITY_ATTRIBUTES, so a bundled
// Windows PowerShell helper (pipe-acl.ps1) opens the live pipe with
// READ_CONTROL|WRITE_DAC (the creator is the object owner, so owner rights
// allow this even when the DACL grants the user only read), replaces the DACL
// with a protected one for the current user and LOCAL SYSTEM, reads it back,
// and returns the live SDDL/ACEs as JSON. This module re-checks that result and
// fails closed.
//
// Limitation, stated rather than hidden: the pipe exists for the short window
// between listen() and the DACL application. The Node named-pipe binding is a
// P2 test/local transport; the production binding and its atomic creation
// remain a separate decision. The Go implementation passes a security
// descriptor to CreateNamedPipeW and has no such window.

import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";

const execFileAsync = promisify(execFile);

const ACL_SCRIPT = fileURLToPath(new URL("./pipe-acl.ps1", import.meta.url));
const SYSTEM_SID = "S-1-5-18";
const USER_ALLOWED_RIGHTS = 0x1f01ff; // FILE_ALL_ACCESS
const SID_PATTERN = /^S-1-\d+(?:-\d+)+$/;
const READ_ACL_ATTEMPTS = 40;
const READ_ACL_DELAY_MS = 50;

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function assertSid(sid, label) {
  if (typeof sid !== "string" || !SID_PATTERN.test(sid)) {
    throw new Error(`invalid ${label} Windows SID: ${JSON.stringify(sid)}`);
  }
}

function aclFailure(result) {
  return new Error(
    `pipe ACL ${result?.stage ?? "helper"} failed: Win32 error ${result?.error ?? "unknown"}`
  );
}

async function runAclScript(pipePath, inspectOnly) {
  const args = [
    "-NoProfile",
    "-NonInteractive",
    "-ExecutionPolicy",
    "Bypass",
    "-File",
    ACL_SCRIPT,
    "-PipePath",
    pipePath,
  ];
  if (inspectOnly) args.push("-InspectOnly");
  let stdout;
  try {
    ({ stdout } = await execFileAsync("powershell.exe", args, {
      encoding: "utf8",
      windowsHide: true,
      timeout: 15000,
    }));
  } catch (err) {
    const detail = (err.stderr || err.message || "").toString().trim();
    throw new Error(`pipe ACL helper failed: ${detail}`);
  }
  const line = stdout
    .split(/\r?\n/)
    .map((value) => value.trim().replace(/^\uFEFF/, ""))
    .filter((value) => value.startsWith("{"))
    .at(-1);
  if (!line) {
    throw new Error(`pipe ACL helper returned no JSON: ${stdout.trim()}`);
  }
  return JSON.parse(line);
}

function stateOf(result) {
  return {
    userSid: result.userSid,
    sddl: result.sddl,
    aces: result.aces,
  };
}

// Fail closed unless the live DACL is protected and grants full control only
// to the current user and LOCAL SYSTEM.
export function assertHardenedAcl(state, userSid) {
  assertSid(userSid, "user");
  if (!state || typeof state.sddl !== "string") {
    throw new Error("missing pipe ACL state");
  }
  if (!/D:P/.test(state.sddl)) {
    throw new Error(`pipe DACL is not protected: ${state.sddl}`);
  }
  if (state.sddl.includes("NO_ACCESS_CONTROL")) {
    throw new Error(`pipe DACL is null: ${state.sddl}`);
  }
  const allowed = new Set([userSid, SYSTEM_SID]);
  if (state.aces.length !== allowed.size) {
    throw new Error(`pipe DACL has the wrong ACE count: ${state.sddl}`);
  }
  const seen = new Set();
  for (const ace of state.aces) {
    if (ace.type !== "Allow") {
      throw new Error(`pipe DACL has a non-allow ACE (${ace.type}) for ${ace.sid}: ${state.sddl}`);
    }
    if (!allowed.has(ace.sid)) {
      throw new Error(`pipe DACL grants unexpected SID ${ace.sid}: ${state.sddl}`);
    }
    if ((ace.rights & USER_ALLOWED_RIGHTS) !== USER_ALLOWED_RIGHTS) {
      throw new Error(
        `pipe DACL ACE for ${ace.sid} is not full control (0x${ace.rights.toString(16)}): ${state.sddl}`
      );
    }
    seen.add(ace.sid);
  }
  for (const sid of allowed) {
    if (!seen.has(sid)) {
      throw new Error(`pipe DACL does not grant ${sid}: ${state.sddl}`);
    }
  }
  if (seen.size !== allowed.size) {
    throw new Error(`pipe DACL has the wrong ACE set: ${state.sddl}`);
  }
}

// Read the live pipe DACL through the native helper. Retries while the accept
// loop is publishing the next instance (ERROR_FILE_NOT_FOUND / PIPE_BUSY).
export async function namedPipeAclState(pipePath) {
  let last = null;
  for (let attempt = 0; attempt < READ_ACL_ATTEMPTS; attempt++) {
    const result = await runAclScript(pipePath, true);
    if (result.ok) {
      assertSid(result.userSid, "user");
      return stateOf(result);
    }
    last = result;
    if (result.stage === "CreateFile" && (result.error === 2 || result.error === 231)) {
      await delay(READ_ACL_DELAY_MS);
      continue;
    }
    throw aclFailure(result);
  }
  throw aclFailure(last);
}

// Apply the restrictive DACL and verify the live read-back. Throws (fail
// closed) when the DACL cannot be applied or verified.
export async function hardenNamedPipeAcl(pipePath) {
  if (process.platform !== "win32") {
    throw new Error("named-pipe ACL hardening is Windows-only");
  }
  let last = null;
  for (let attempt = 0; attempt < 10; attempt++) {
    const result = await runAclScript(pipePath, false);
    if (result.ok) {
      assertSid(result.userSid, "user");
      assertHardenedAcl(result, result.userSid);
      return stateOf(result);
    }
    last = result;
    if (result.stage === "CreateFile" && (result.error === 2 || result.error === 231)) {
      await delay(READ_ACL_DELAY_MS);
      continue;
    }
    throw aclFailure(result);
  }
  throw aclFailure(last);
}
