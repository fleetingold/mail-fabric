// RIK seed key-provider abstraction (M1.4 Rust parity with Node).
//
// A provider answers one question only: how are the raw seed-file bytes
// obtained?
//   - `plaintext` (default): read the explicit seed file as before.
//   - `dpapi`:                read a Windows DPAPI (CurrentUser) blob and
//                             unprotect it with the current Windows user.
//
// Both providers hand the same bytes to `load_rik_key_with_provider`, so seed
// encoding, key-id validation and PKCS#8/signing-key construction stay shared.
// DPAPI execution uses the same fixed PowerShell helper as the Node slice: the
// blob is written to the helper's stdin and the decrypted seed is read back from
// stdout as base64. Neither the blob nor the seed ever appears in a process
// argument, an environment variable or a command line. Any helper failure,
// timeout, malformed response or truncated/garbage output fails closed before a
// key is constructed.

use std::io::{Read, Write};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;

use super::CliError;

const MAX_SEED_FILE_BYTES: usize = 4096;
const MAX_DPAPI_BLOB_BYTES: usize = 16384;
const DPAPI_MIN_BLOB_BYTES: usize = 64;
const HELPER_TIMEOUT: Duration = Duration::from_secs(30);
const HELPER_PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const HELPER_MAX_BUFFER: usize = 1024 * 1024;

const DPAPI_BLOB_VERSION: [u8; 4] = [0x01, 0x00, 0x00, 0x00];
const DPAPI_PROVIDER_GUID: [u8; 16] = [
    0xd0, 0x8c, 0x9d, 0xdf, 0x01, 0x15, 0xd1, 0x11, 0x8c, 0x7a, 0x00, 0xc0, 0x4f, 0xc2, 0x97,
    0xeb,
];

// Fixed, content-free helper programs. Kept as constants so no caller can ever
// interpolate data into the script.
const DPAPI_UNPROTECT_SCRIPT: &str = r#"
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
"#;

const DPAPI_PROTECT_SCRIPT: &str = r#"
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
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyProvider {
    Plaintext,
    Dpapi,
}

/// Select a key provider. Absence/empty selects `plaintext`, matching Node's
/// `normalizeKeyProvider(undefined|null|"")`.
pub fn normalize_key_provider(value: Option<&str>) -> Result<KeyProvider, CliError> {
    match value {
        None | Some("") | Some("plaintext") => Ok(KeyProvider::Plaintext),
        Some("dpapi") => Ok(KeyProvider::Dpapi),
        Some(_) => Err(CliError::new(
            "E_PROTO",
            "rik_key_provider_invalid",
            "RIK key provider must be plaintext or dpapi",
        )),
    }
}

fn proto(reason: &'static str, message: impl Into<String>) -> CliError {
    CliError::new("E_PROTO", reason, message)
}

fn helper_failed() -> CliError {
    proto(
        "rik_dpapi_helper_failed",
        "the DPAPI helper process could not run",
    )
}

fn unprotect_failed() -> CliError {
    proto(
        "rik_dpapi_unprotect_failed",
        "the DPAPI blob could not be decrypted for the current user",
    )
}

/// Volatile zeroing for temporary seed/plaintext buffers.
pub(super) fn zero_bytes(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // SAFETY: `byte` is a valid, uniquely borrowed u8 for this iteration.
        unsafe {
            std::ptr::write_volatile(byte, 0);
        }
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

fn encoded_command(script: &str) -> String {
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    STANDARD.encode(bytes)
}

fn helper_arguments(script: &str) -> Vec<String> {
    vec![
        "-NoProfile".to_string(),
        "-NonInteractive".to_string(),
        "-EncodedCommand".to_string(),
        encoded_command(script),
    ]
}

fn hide_window(command: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    {
        let _ = command;
    }
}

fn command_status_with_timeout(
    mut command: Command,
    timeout: Duration,
) -> Option<ExitStatus> {
    let mut child = command.spawn().ok()?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

fn resolve_dpapi_helper() -> Option<String> {
    static CACHED: OnceLock<Option<String>> = OnceLock::new();
    CACHED
        .get_or_init(|| {
            if !cfg!(windows) {
                return None;
            }
            for candidate in ["pwsh", "powershell.exe"] {
                let mut command = Command::new(candidate);
                command
                    .args(["-NoProfile", "-NonInteractive", "-Command", "exit 0"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                hide_window(&mut command);
                if command_status_with_timeout(command, HELPER_PROBE_TIMEOUT)
                    .map(|status| status.success())
                    .unwrap_or(false)
                {
                    return Some(candidate.to_string());
                }
            }
            None
        })
        .clone()
}

struct HelperOutput {
    success: bool,
    stdout: Vec<u8>,
}

fn run_helper(script: &str, input: &[u8]) -> Result<HelperOutput, CliError> {
    let Some(helper) = resolve_dpapi_helper() else {
        return Err(proto(
            "rik_dpapi_unsupported",
            "the DPAPI RIK key provider requires Windows and PowerShell",
        ));
    };
    let mut command = Command::new(&helper);
    command
        .args(helper_arguments(script))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    hide_window(&mut command);
    let mut child = command.spawn().map_err(|_| helper_failed())?;
    let stdin = child.stdin.take().ok_or_else(helper_failed)?;
    let stdout = child.stdout.take().ok_or_else(helper_failed)?;

    let overflow = Arc::new(AtomicBool::new(false));
    let input_buffer = input.to_vec();
    let writer = thread::spawn(move || {
        let mut stdin = stdin;
        let mut input_buffer = input_buffer;
        let result = stdin
            .write_all(&input_buffer)
            .and_then(|()| stdin.flush());
        zero_bytes(&mut input_buffer);
        result
    });
    let reader_overflow = Arc::clone(&overflow);
    let reader = thread::spawn(move || {
        let mut stdout = stdout;
        let mut output = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match stdout.read(&mut chunk) {
                Ok(0) => break,
                Ok(read) => {
                    if output.len().saturating_add(read) > HELPER_MAX_BUFFER {
                        reader_overflow.store(true, Ordering::SeqCst);
                        break;
                    }
                    output.extend_from_slice(&chunk[..read]);
                }
                Err(_) => break,
            }
        }
        output
    });

    let deadline = Instant::now() + HELPER_TIMEOUT;
    let status = loop {
        if overflow.load(Ordering::SeqCst) {
            let _ = child.kill();
            let _ = child.wait();
            let _ = writer.join();
            let _ = reader.join();
            return Err(helper_failed());
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = writer.join();
                    let _ = reader.join();
                    return Err(helper_failed());
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = writer.join();
                let _ = reader.join();
                return Err(helper_failed());
            }
        }
    };

    let write_result = writer.join().map_err(|_| helper_failed())?;
    let stdout = reader.join().map_err(|_| helper_failed())?;
    if overflow.load(Ordering::SeqCst) || write_result.is_err() {
        return Err(helper_failed());
    }
    Ok(HelperOutput {
        success: status.success(),
        stdout,
    })
}

fn valid_base64_text(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let mut padding = 0usize;
    for (index, byte) in bytes.iter().enumerate() {
        if *byte == b'=' {
            if index == 0 || padding == 2 {
                return false;
            }
            padding += 1;
        } else if byte.is_ascii_alphanumeric() || *byte == b'+' || *byte == b'/' {
            if padding > 0 {
                return false;
            }
        } else {
            return false;
        }
    }
    true
}

fn decode_helper_plaintext(output: &HelperOutput) -> Result<Vec<u8>, CliError> {
    if !output.success {
        return Err(unprotect_failed());
    }
    let Ok(text) = std::str::from_utf8(&output.stdout) else {
        return Err(unprotect_failed());
    };
    let text = text.trim();
    if text.is_empty() || !valid_base64_text(text) {
        return Err(unprotect_failed());
    }
    let mut plain = STANDARD.decode(text.as_bytes()).map_err(|_| unprotect_failed())?;
    if plain.is_empty() {
        zero_bytes(&mut plain);
        return Err(unprotect_failed());
    }
    if plain.len() > MAX_SEED_FILE_BYTES {
        zero_bytes(&mut plain);
        return Err(proto(
            "rik_key_too_large",
            "RIK seed file is larger than 4096 bytes",
        ));
    }
    Ok(plain)
}

/// Unprotect a Windows DPAPI (CurrentUser) blob. Exported for tests and future
/// provisioning; the CLI only calls `read_seed_bytes`.
pub fn dpapi_unprotect_bytes(blob: &[u8]) -> Result<Vec<u8>, CliError> {
    if blob.len() < DPAPI_MIN_BLOB_BYTES {
        return Err(proto("rik_dpapi_blob_invalid", "the DPAPI blob is too small"));
    }
    if blob.len() > MAX_DPAPI_BLOB_BYTES {
        return Err(proto(
            "rik_dpapi_too_large",
            "the DPAPI blob is larger than 16384 bytes",
        ));
    }
    if blob[..DPAPI_BLOB_VERSION.len()] != DPAPI_BLOB_VERSION[..] {
        return Err(proto(
            "rik_dpapi_blob_invalid",
            "the DPAPI blob has an unknown version",
        ));
    }
    let guid_end = 4 + DPAPI_PROVIDER_GUID.len();
    if blob[4..guid_end] != DPAPI_PROVIDER_GUID[..] {
        return Err(proto(
            "rik_dpapi_blob_invalid",
            "the DPAPI blob has an unknown provider",
        ));
    }
    let mut output = run_helper(DPAPI_UNPROTECT_SCRIPT, blob)?;
    let result = decode_helper_plaintext(&output);
    zero_bytes(&mut output.stdout);
    result
}

fn decode_protect_blob(output: &HelperOutput) -> Result<Vec<u8>, CliError> {
    if !output.success || output.stdout.is_empty() {
        return Err(proto(
            "rik_dpapi_helper_failed",
            "the DPAPI helper process could not protect the seed",
        ));
    }
    let Ok(text) = std::str::from_utf8(&output.stdout) else {
        return Err(proto(
            "rik_dpapi_helper_failed",
            "the DPAPI helper process returned an invalid blob",
        ));
    };
    let text = text.trim();
    if text.is_empty() || !valid_base64_text(text) {
        return Err(proto(
            "rik_dpapi_helper_failed",
            "the DPAPI helper process returned an invalid blob",
        ));
    }
    STANDARD.decode(text.as_bytes()).map_err(|_| {
        proto(
            "rik_dpapi_helper_failed",
            "the DPAPI helper process returned an invalid blob",
        )
    })
}

/// Protect seed-file text with Windows DPAPI (CurrentUser).
///
/// Test/provisioning helper only: no CLI command reaches it, it never generates
/// key material and it does not print the plaintext. Returns raw blob bytes.
pub fn dpapi_protect_bytes(plaintext: &[u8]) -> Result<Vec<u8>, CliError> {
    if plaintext.is_empty() {
        return Err(proto(
            "rik_dpapi_plaintext_invalid",
            "the DPAPI plaintext is empty",
        ));
    }
    if plaintext.len() > MAX_SEED_FILE_BYTES {
        return Err(proto(
            "rik_key_too_large",
            "RIK seed file is larger than 4096 bytes",
        ));
    }
    let mut output = run_helper(DPAPI_PROTECT_SCRIPT, plaintext)?;
    let result = decode_protect_blob(&output);
    zero_bytes(&mut output.stdout);
    result
}

fn read_plaintext_seed(path: &str) -> Result<Vec<u8>, CliError> {
    let metadata = std::fs::metadata(path).map_err(|err| {
        proto("rik_key_unreadable", format!("cannot read RIK seed file: {err}"))
    })?;
    if metadata.len() > MAX_SEED_FILE_BYTES as u64 {
        return Err(proto(
            "rik_key_too_large",
            "RIK seed file is larger than 4096 bytes",
        ));
    }
    let mut raw = std::fs::read(path).map_err(|err| {
        proto("rik_key_unreadable", format!("cannot read RIK seed file: {err}"))
    })?;
    if raw.len() > MAX_SEED_FILE_BYTES {
        zero_bytes(&mut raw);
        return Err(proto(
            "rik_key_too_large",
            "RIK seed file is larger than 4096 bytes",
        ));
    }
    Ok(raw)
}

/// Read raw seed-file bytes through the selected provider. `None`/empty keeps
/// the historical plaintext behavior. Any failure returns before key material.
pub fn read_seed_bytes(path: &str, provider: Option<&str>) -> Result<Vec<u8>, CliError> {
    let selected = normalize_key_provider(provider)?;
    match selected {
        KeyProvider::Plaintext => read_plaintext_seed(path),
        KeyProvider::Dpapi => {
            let blob = std::fs::read(path).map_err(|_| {
                proto(
                    "rik_dpapi_unreadable",
                    "cannot read the DPAPI RIK seed file",
                )
            })?;
            dpapi_unprotect_bytes(&blob)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_normalization_matches_node() {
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
    }

    #[test]
    fn helper_arguments_only_carry_the_constant_script() {
        let args = helper_arguments(DPAPI_UNPROTECT_SCRIPT);
        assert_eq!(args.len(), 4);
        assert_eq!(args[0], "-NoProfile");
        assert_eq!(args[1], "-NonInteractive");
        assert_eq!(args[2], "-EncodedCommand");
        assert_eq!(args[3], encoded_command(DPAPI_UNPROTECT_SCRIPT));
        let joined = args.join(" ");
        assert!(!joined.contains("feedfacecafebeef"));
    }

    #[test]
    fn helper_output_decoder_is_fail_closed() {
        let failed = HelperOutput {
            success: false,
            stdout: Vec::new(),
        };
        assert_eq!(
            decode_helper_plaintext(&failed).unwrap_err().reason,
            "rik_dpapi_unprotect_failed"
        );
        let invalid = HelperOutput {
            success: true,
            stdout: b"not base64!".to_vec(),
        };
        assert_eq!(
            decode_helper_plaintext(&invalid).unwrap_err().reason,
            "rik_dpapi_unprotect_failed"
        );
        let oversized = HelperOutput {
            success: true,
            stdout: STANDARD.encode(vec![b'a'; MAX_SEED_FILE_BYTES + 1]).into_bytes(),
        };
        assert_eq!(
            decode_helper_plaintext(&oversized).unwrap_err().reason,
            "rik_key_too_large"
        );
        let valid = HelperOutput {
            success: true,
            stdout: STANDARD.encode(b"hello").into_bytes(),
        };
        assert_eq!(decode_helper_plaintext(&valid).unwrap(), b"hello");
    }

    #[test]
    fn zero_bytes_clears_the_whole_buffer() {
        let mut buffer = vec![0x5au8; 64];
        zero_bytes(&mut buffer);
        assert!(buffer.iter().all(|byte| *byte == 0));
    }
}
