# Windows named-pipe DACL helper for the Node reference implementation.
#
# Node/libuv creates the pipe with the process default DACL and exposes no
# SECURITY_ATTRIBUTES API. This test/local transport therefore opens the live
# pipe with READ_CONTROL|WRITE_DAC (the creator is the object owner, so owner
# rights allow this even when the default DACL grants the user only read),
# replaces the DACL with a protected one for the current user and LOCAL SYSTEM,
# reads the live DACL back, and prints it as JSON.
#
# It deliberately does not use Get-Acl or icacls: both fail with error 87 for a
# non-elevated user on a pipe whose default DACL does not grant WRITE_DAC,
# while the native CreateFile/GetSecurityInfo path works there.
#
# Output: one JSON object. Exit code 0 for "ran"; "ok":false carries the stage
# and Win32 error. Node re-checks the ACE list and fails closed.

param(
  [Parameter(Mandatory = $true)][string]$PipePath,
  [switch]$InspectOnly
)

$ErrorActionPreference = "Stop"

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;

public static class PipeAcl
{
    private const uint ReadControl = 0x00020000;
    private const uint WriteDac = 0x00040000;
    private const uint FileShareRead = 0x00000001;
    private const uint FileShareWrite = 0x00000002;
    private const uint OpenExisting = 3;
    private const int SeKernelObject = 6;
    private const uint DaclSecurityInformation = 0x00000004;
    private const uint ProtectedDaclSecurityInformation = 0x80000000;
    private const string SystemSid = "S-1-5-18";
    private const string FullControlSddl = "FA";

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

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint GetSecurityInfo(
        IntPtr handle,
        int objectType,
        uint securityInfo,
        IntPtr owner,
        IntPtr group,
        IntPtr dacl,
        IntPtr sacl,
        out IntPtr securityDescriptor
    );

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint SetSecurityInfo(
        IntPtr handle,
        int objectType,
        uint securityInfo,
        IntPtr owner,
        IntPtr group,
        IntPtr dacl,
        IntPtr sacl
    );

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string sddl,
        uint revision,
        out IntPtr securityDescriptor,
        IntPtr size
    );

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(
        IntPtr securityDescriptor,
        uint revision,
        uint securityInfo,
        out IntPtr stringSecurityDescriptor,
        out uint stringLength
    );

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetSecurityDescriptorDacl(
        IntPtr securityDescriptor,
        out bool daclPresent,
        out IntPtr dacl,
        out bool daclDefaulted
    );

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetAce(IntPtr acl, uint index, out IntPtr ace);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ConvertSidToStringSidW(IntPtr sid, out IntPtr sidString);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);

    private static string SidToString(IntPtr sid)
    {
        IntPtr text;
        if (!ConvertSidToStringSidW(sid, out text))
        {
            return "";
        }
        try
        {
            return Marshal.PtrToStringUni(text);
        }
        finally
        {
            LocalFree(text);
        }
    }

    private static string JsonEscape(string value)
    {
        if (value == null)
        {
            return "";
        }
        return value.Replace("\\", "\\\\").Replace("\"", "\\\"");
    }

    private static string Error(string stage, int code)
    {
        return "{\"ok\":false,\"stage\":\"" + stage + "\",\"error\":" + code + "}";
    }

    private static string ReadState(IntPtr handle, string userSid)
    {
        IntPtr descriptor;
        uint result = GetSecurityInfo(
            handle,
            SeKernelObject,
            DaclSecurityInformation,
            IntPtr.Zero,
            IntPtr.Zero,
            IntPtr.Zero,
            IntPtr.Zero,
            out descriptor
        );
        if (result != 0)
        {
            return Error("GetSecurityInfo", (int)result);
        }
        try
        {
            bool present;
            IntPtr dacl;
            bool defaulted;
            if (!GetSecurityDescriptorDacl(descriptor, out present, out dacl, out defaulted))
            {
                return Error("GetSecurityDescriptorDacl", Marshal.GetLastWin32Error());
            }
            if (!present || dacl == IntPtr.Zero)
            {
                return "{\"ok\":false,\"stage\":\"DaclMissing\",\"error\":0}";
            }

            IntPtr text;
            uint textLength;
            if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor,
                1,
                DaclSecurityInformation,
                out text,
                out textLength))
            {
                return Error("ConvertSddlToString", Marshal.GetLastWin32Error());
            }
            string sddl;
            try
            {
                sddl = Marshal.PtrToStringUni(text);
            }
            finally
            {
                LocalFree(text);
            }

            int aceCount = Marshal.ReadInt16(dacl, 4);
            StringBuilder aces = new StringBuilder();
            for (uint i = 0; i < (uint)aceCount; i++)
            {
                IntPtr ace;
                if (!GetAce(dacl, i, out ace))
                {
                    return Error("GetAce", Marshal.GetLastWin32Error());
                }
                byte aceType = Marshal.ReadByte(ace, 0);
                uint rights = (uint)Marshal.ReadInt32(ace, 4);
                string sid = SidToString(IntPtr.Add(ace, 8));
                string type = aceType == 0 ? "Allow" : (aceType == 1 ? "Deny" : "Other");
                if (i > 0)
                {
                    aces.Append(",");
                }
                aces.Append("{\"type\":\"").Append(type)
                    .Append("\",\"rights\":").Append(rights)
                    .Append(",\"sid\":\"").Append(JsonEscape(sid)).Append("\"}");
            }
            return "{\"ok\":true,\"userSid\":\"" + JsonEscape(userSid) + "\",\"sddl\":\"" + JsonEscape(sddl) + "\",\"aces\":[" + aces + "]}";
        }
        finally
        {
            LocalFree(descriptor);
        }
    }

    private static IntPtr OpenPipe(string pipePath, uint access, out int error)
    {
        IntPtr handle = CreateFileW(
            pipePath,
            access,
            FileShareRead | FileShareWrite,
            IntPtr.Zero,
            OpenExisting,
            0,
            IntPtr.Zero
        );
        error = Marshal.GetLastWin32Error();
        return handle;
    }

    public static string Apply(string pipePath)
    {
        string userSid = WindowsIdentity.GetCurrent().User.Value;
        string daclSddl = "D:P(A;;" + FullControlSddl + ";;;" + SystemSid + ")";
        if (!string.Equals(userSid, SystemSid, StringComparison.OrdinalIgnoreCase))
        {
            daclSddl += "(A;;" + FullControlSddl + ";;;" + userSid + ")";
        }

        IntPtr requested;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(daclSddl, 1, out requested, IntPtr.Zero))
        {
            return Error("ConvertStringToSddl", Marshal.GetLastWin32Error());
        }
        try
        {
            bool present;
            IntPtr dacl;
            bool defaulted;
            if (!GetSecurityDescriptorDacl(requested, out present, out dacl, out defaulted) || !present || dacl == IntPtr.Zero)
            {
                return Error("GetSecurityDescriptorDacl", Marshal.GetLastWin32Error());
            }

            int openError;
            IntPtr handle = OpenPipe(pipePath, ReadControl | WriteDac, out openError);
            if (handle == new IntPtr(-1))
            {
                return Error("CreateFile", openError);
            }
            try
            {
                uint result = SetSecurityInfo(
                    handle,
                    SeKernelObject,
                    DaclSecurityInformation | ProtectedDaclSecurityInformation,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    dacl,
                    IntPtr.Zero
                );
                if (result != 0)
                {
                    return Error("SetSecurityInfo", (int)result);
                }
                return ReadState(handle, userSid);
            }
            finally
            {
                CloseHandle(handle);
            }
        }
        finally
        {
            LocalFree(requested);
        }
    }

    public static string Inspect(string pipePath)
    {
        int openError;
        IntPtr handle = OpenPipe(pipePath, ReadControl, out openError);
        if (handle == new IntPtr(-1))
        {
            return Error("CreateFile", openError);
        }
        try
        {
            return ReadState(handle, WindowsIdentity.GetCurrent().User.Value);
        }
        finally
        {
            CloseHandle(handle);
        }
    }
}
'@

if ($InspectOnly) {
  [PipeAcl]::Inspect($PipePath)
} else {
  [PipeAcl]::Apply($PipePath)
}
