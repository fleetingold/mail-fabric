# Windows named-pipe ACL probe (test-only).
#
# Opens the pipe with a real client handle, optionally under a restricted token
# whose restricting SID list contains only the supplied SID. The caller uses
# this to prove the live DACL, not just its SDDL text:
#   - restricted token S-1-5-18 (SYSTEM) must still open;
#   - restricted tokens for Everyone / ANONYMOUS LOGON / BUILTIN\Users must be
#     denied with ERROR_ACCESS_DENIED (5).
#
# Output: one JSON object on stdout. Exit code 0 when the probe ran; the caller
# interprets "opened" and "error". No protocol bytes are written.

param(
  [Parameter(Mandatory = $true)][string]$PipePath,
  [Parameter(Mandatory = $true)][string]$RestrictSid
)

$ErrorActionPreference = "Stop"

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Threading;

public static class PipeAclProbe
{
    private const uint GenericRead = 0x80000000;
    private const uint FileShareRead = 0x00000001;
    private const uint FileShareWrite = 0x00000002;
    private const uint OpenExisting = 3;
    private const uint TokenAssignPrimary = 0x0001;
    private const uint TokenDuplicate = 0x0002;
    private const uint TokenImpersonate = 0x0004;
    private const uint TokenQuery = 0x0008;
    private const uint TokenAllAccess = 0x000F01FF;
    private const uint DisableMaxPrivilege = 0x00000001;
    private const int SecurityImpersonation = 2;
    private const int TokenImpersonation = 2;
    private const int ErrorFileNotFound = 2;
    private const int ErrorPipeBusy = 231;

    [StructLayout(LayoutKind.Sequential)]
    private struct SidAndAttributes
    {
        public IntPtr Sid;
        public uint Attributes;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateFileW(
        string name,
        uint access,
        uint share,
        IntPtr securityAttributes,
        uint disposition,
        uint flags,
        IntPtr templateFile
    );

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ConvertStringSidToSidW(string sid, out IntPtr sidPointer);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CreateRestrictedToken(
        IntPtr existingToken,
        uint flags,
        uint disableSidCount,
        IntPtr disableSids,
        uint deletePrivilegeCount,
        IntPtr deletePrivileges,
        uint restrictSidCount,
        SidAndAttributes[] restrictSids,
        out IntPtr newToken
    );

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DuplicateTokenEx(
        IntPtr existingToken,
        uint desiredAccess,
        IntPtr tokenAttributes,
        int impersonationLevel,
        int tokenType,
        out IntPtr newToken
    );

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool ImpersonateLoggedOnUser(IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool RevertToSelf();

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);

    private static string Error(string stage, int code)
    {
        return "{\"opened\":false,\"stage\":\"" + stage + "\",\"error\":" + code + "}";
    }

    public static string Restricted(string pipePath, string restrictSid)
    {
        IntPtr baseToken;
        if (!OpenProcessToken(
            GetCurrentProcess(),
            TokenAssignPrimary | TokenDuplicate | TokenImpersonate | TokenQuery,
            out baseToken))
        {
            return Error("OpenProcessToken", Marshal.GetLastWin32Error());
        }
        try
        {
            IntPtr sid;
            if (!ConvertStringSidToSidW(restrictSid, out sid))
            {
                return Error("ConvertStringSidToSidW", Marshal.GetLastWin32Error());
            }
            try
            {
                SidAndAttributes[] restrict = new SidAndAttributes[1];
                restrict[0].Sid = sid;
                restrict[0].Attributes = 0;

                IntPtr restricted;
                if (!CreateRestrictedToken(
                    baseToken,
                    DisableMaxPrivilege,
                    0, IntPtr.Zero,
                    0, IntPtr.Zero,
                    1, restrict,
                    out restricted))
                {
                    return Error("CreateRestrictedToken", Marshal.GetLastWin32Error());
                }
                try
                {
                    IntPtr impersonation;
                    if (!DuplicateTokenEx(
                        restricted,
                        TokenAllAccess,
                        IntPtr.Zero,
                        SecurityImpersonation,
                        TokenImpersonation,
                        out impersonation))
                    {
                        return Error("DuplicateTokenEx", Marshal.GetLastWin32Error());
                    }
                    try
                    {
                        if (!ImpersonateLoggedOnUser(impersonation))
                        {
                            return Error("ImpersonateLoggedOnUser", Marshal.GetLastWin32Error());
                        }
                        try
                        {
                            DateTime deadline = DateTime.UtcNow.AddSeconds(2);
                            while (true)
                            {
                                IntPtr handle = CreateFileW(
                                    pipePath,
                                    GenericRead,
                                    FileShareRead | FileShareWrite,
                                    IntPtr.Zero,
                                    OpenExisting,
                                    0,
                                    IntPtr.Zero);
                                int code = Marshal.GetLastWin32Error();
                                if (handle != new IntPtr(-1))
                                {
                                    CloseHandle(handle);
                                    return "{\"opened\":true}";
                                }
                                if (code != ErrorPipeBusy && code != ErrorFileNotFound)
                                {
                                    return Error("CreateFile", code);
                                }
                                if (DateTime.UtcNow > deadline)
                                {
                                    return Error("CreateFile", code);
                                }
                                Thread.Sleep(10);
                            }
                        }
                        finally
                        {
                            RevertToSelf();
                        }
                    }
                    finally
                    {
                        CloseHandle(impersonation);
                    }
                }
                finally
                {
                    CloseHandle(restricted);
                }
            }
            finally
            {
                LocalFree(sid);
            }
        }
        finally
        {
            CloseHandle(baseToken);
        }
    }
}
'@

[PipeAclProbe]::Restricted($PipePath, $RestrictSid)
