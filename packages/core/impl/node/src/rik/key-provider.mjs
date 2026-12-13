// RIK seed key-provider abstraction (M1.4 first slice).
//
// A provider answers one question only: how are the raw seed-file bytes obtained?
//   - `plaintext` (default): read the explicit seed file, exactly as before.
//   - `dpapi`:                read a Windows DPAPI (CurrentUser) blob and
//                             unprotect it with the current Windows user.
//
// Both providers hand the same bytes to `loadRikKey`, so the seed encoding
// (64 hex / 43 base64url), the key-id check and the PKCS#8 construction are
// unchanged. Key generation and provisioning are out of scope: this module
// never generates key material, is not wired to any CLI write command, and
// never includes seed or plaintext bytes in an error, log or evidence line.
//
// DPAPI execution: the blob is written to the helper's stdin and the decrypted
// seed is read back from stdout as base64. Neither the blob nor the seed ever
// appears in a process argument, an environment variable or a command line.
// Any helper failure, timeout, malformed response or truncated/garbage output
// fails closed before a key is constructed. A blob bound to another Windows
// user's master key cannot be decrypted because the DPAPI call is
// DataProtectionScope::CurrentUser.

import { spawnSync } from "node:child_process";
import fs from "node:fs";

import { RikError } from "./errors.mjs";

export const KEY_PROVIDER_PLAINTEXT = "plaintext";
export const KEY_PROVIDER_DPAPI = "dpapi";
export const KEY_PROVIDERS = Object.freeze([KEY_PROVIDER_PLAINTEXT, KEY_PROVIDER_DPAPI]);

const MAX_SEED_FILE_BYTES = 4096;
const MAX_DPAPI_BLOB_BYTES = 16384;
const DPAPI_BLOB_VERSION = Buffer.from("01000000", "hex");
const DPAPI_PROVIDER_GUID = Buffer.from("d08c9ddf0115d1118c7a00c04fc297eb", "hex");
const DPAPI_MIN_BLOB_BYTES = 64;
const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;
const HELPER_TIMEOUT_MS = 30_000;
const HELPER_MAX_BUFFER = 1024 * 1024;

// Fixed, content-free helper program. Kept as a constant so no caller can ever
// interpolate data into the script.
const DPAPI_UNPROTECT_SCRIPT = `
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
$stdin = [Console]::OpenStandardInput()
$memory = New-Object System.IO.MemoryStream
$stdin.CopyTo($memory)
$blob = $memory.ToArray()
try {
  $plain = [System.Security.Cryptography.ProtectedData]::Unprotect(
    $blob,
    $null,
    [System.Security.Cryptography.DataProtectionScope]::CurrentUser
  )
} catch {
  [Console]::Error.Write('rik-dpapi-unprotect-failed')
  exit 22
}
[Console]::Out.Write([Convert]::ToBase64String($plain))
`;

const DPAPI_PROTECT_SCRIPT = `
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
$stdin = [Console]::OpenStandardInput()
$memory = New-Object System.IO.MemoryStream
$stdin.CopyTo($memory)
$plain = $memory.ToArray()
$blob = [System.Security.Cryptography.ProtectedData]::Protect(
  $plain,
  $null,
  [System.Security.Cryptography.DataProtectionScope]::CurrentUser
)
[Console]::Out.Write([Convert]::ToBase64String($blob))
`;

let cachedHelper;

function proto(reason, message) {
  return new RikError("E_PROTO", reason, message);
}

function encodedCommand(script) {
  return Buffer.from(script, "utf16le").toString("base64");
}

/**
 * Resolve the PowerShell executable used for DPAPI. PowerShell 7 (`pwsh`) is
 * preferred; Windows PowerShell 5.1 (`powershell.exe`) is the fallback and gets
 * `System.Security` loaded explicitly by the script. The result is cached for
 * this process only.
 */
function resolveDpapiHelper(platform) {
  if (platform !== "win32") {
    cachedHelper = null;
    return null;
  }
  if (cachedHelper !== undefined) return cachedHelper;
  for (const candidate of ["pwsh", "powershell.exe"]) {
    const probe = spawnSync(candidate, ["-NoProfile", "-NonInteractive", "-Command", "exit 0"], {
      stdio: "ignore",
      windowsHide: true,
      timeout: 10_000,
    });
    if (!probe.error && probe.status === 0) {
      cachedHelper = candidate;
      return cachedHelper;
    }
  }
  cachedHelper = null;
  return null;
}

function runHelper(script, input) {
  const helper = resolveDpapiHelper(process.platform);
  if (helper === null) {
    throw proto(
      "rik_dpapi_unsupported",
      "the DPAPI RIK key provider requires Windows and PowerShell"
    );
  }
  const result = spawnSync(
    helper,
    ["-NoProfile", "-NonInteractive", "-EncodedCommand", encodedCommand(script)],
    {
      input,
      windowsHide: true,
      timeout: HELPER_TIMEOUT_MS,
      maxBuffer: HELPER_MAX_BUFFER,
    }
  );
  if (result.error) {
    // Never echo process diagnostics: they may contain input fragments.
    throw proto("rik_dpapi_helper_failed", "the DPAPI helper process could not run");
  }
  return result;
}

function decodeHelperPlaintext(result) {
  if (result.status !== 0 || result.signal !== null) {
    throw proto(
      "rik_dpapi_unprotect_failed",
      "the DPAPI blob could not be decrypted for the current user"
    );
  }
  const text = result.stdout.toString("ascii").trim();
  if (text.length === 0 || !BASE64.test(text)) {
    throw proto(
      "rik_dpapi_unprotect_failed",
      "the DPAPI blob could not be decrypted for the current user"
    );
  }
  const plain = Buffer.from(text, "base64");
  if (plain.length === 0) {
    plain.fill(0);
    throw proto(
      "rik_dpapi_unprotect_failed",
      "the DPAPI blob could not be decrypted for the current user"
    );
  }
  if (plain.length > MAX_SEED_FILE_BYTES) {
    plain.fill(0);
    throw proto("rik_key_too_large", "RIK seed file is larger than 4096 bytes");
  }
  return plain;
}

/**
 * Unprotect a Windows DPAPI (CurrentUser) blob. Exported for tests and for a
 * future `key-protect` provisioning command; the `mf-rik` CLI in this slice is
 * read-only and only calls `readSeedBytes`.
 */
export function dpapiUnprotectBytes(blob) {
  if (!Buffer.isBuffer(blob) || blob.length < DPAPI_MIN_BLOB_BYTES) {
    throw proto("rik_dpapi_blob_invalid", "the DPAPI blob is too small");
  }
  if (blob.length > MAX_DPAPI_BLOB_BYTES) {
    throw proto("rik_dpapi_too_large", "the DPAPI blob is larger than 16384 bytes");
  }
  if (!blob.subarray(0, DPAPI_BLOB_VERSION.length).equals(DPAPI_BLOB_VERSION)) {
    throw proto("rik_dpapi_blob_invalid", "the DPAPI blob has an unknown version");
  }
  if (!blob.subarray(4, 4 + DPAPI_PROVIDER_GUID.length).equals(DPAPI_PROVIDER_GUID)) {
    throw proto("rik_dpapi_blob_invalid", "the DPAPI blob has an unknown provider");
  }
  const result = runHelper(DPAPI_UNPROTECT_SCRIPT, blob);
  return decodeHelperPlaintext(result);
}

/**
 * Protect seed-file text with Windows DPAPI (CurrentUser).
 *
 * Test/provisioning helper only: no CLI command reaches it, it never generates
 * key material and it does not print the plaintext. It returns the raw DPAPI
 * blob bytes (not base64).
 */
export function dpapiProtectBytes(plaintext) {
  if (!Buffer.isBuffer(plaintext) || plaintext.length === 0) {
    throw proto("rik_dpapi_plaintext_invalid", "the DPAPI plaintext is empty");
  }
  if (plaintext.length > MAX_SEED_FILE_BYTES) {
    throw proto("rik_key_too_large", "RIK seed file is larger than 4096 bytes");
  }
  const result = runHelper(DPAPI_PROTECT_SCRIPT, plaintext);
  if (result.status !== 0 || result.signal !== null || result.stdout.length === 0) {
    throw proto("rik_dpapi_helper_failed", "the DPAPI helper process could not protect the seed");
  }
  const text = result.stdout.toString("ascii").trim();
  if (text.length === 0 || !BASE64.test(text)) {
    throw proto("rik_dpapi_helper_failed", "the DPAPI helper process returned an invalid blob");
  }
  return Buffer.from(text, "base64");
}

export function normalizeKeyProvider(value) {
  if (value === undefined || value === null || value === "") {
    return KEY_PROVIDER_PLAINTEXT;
  }
  if (value !== KEY_PROVIDER_PLAINTEXT && value !== KEY_PROVIDER_DPAPI) {
    throw proto(
      "rik_key_provider_invalid",
      "RIK key provider must be plaintext or dpapi"
    );
  }
  return value;
}

/**
 * Read the raw seed-file bytes through the selected provider. The plaintext
 * provider keeps the historical read rules; the DPAPI provider adds unprotect.
 * Any failure throws a RikError before the caller sees key material.
 */
export function readSeedBytes(file, provider = KEY_PROVIDER_PLAINTEXT) {
  const selected = normalizeKeyProvider(provider);
  if (selected === KEY_PROVIDER_PLAINTEXT) {
    let raw;
    try {
      raw = fs.readFileSync(file);
    } catch (err) {
      throw proto("rik_key_unreadable", `cannot read RIK seed file: ${err.message}`);
    }
    if (raw.length > MAX_SEED_FILE_BYTES) {
      throw proto("rik_key_too_large", "RIK seed file is larger than 4096 bytes");
    }
    return raw;
  }
  let blob;
  try {
    blob = fs.readFileSync(file);
  } catch {
    throw proto("rik_dpapi_unreadable", "cannot read the DPAPI RIK seed file");
  }
  return dpapiUnprotectBytes(blob);
}
