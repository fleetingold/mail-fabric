//go:build windows

package transport

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

const (
	seKernelObject          = 6
	daclSecurityInformation = 0x00000004
	readControl             = 0x00020000
	seDaclProtected         = 0x1000
	accessAllowedAceType    = 0
)

var (
	procGetSecurityInfo           = advapi32.NewProc("GetSecurityInfo")
	procGetSecurityDescriptorDacl = advapi32.NewProc("GetSecurityDescriptorDacl")
)

type aclHeader struct {
	revision uint8
	sbz1     uint8
	size     uint16
	aceCount uint16
	sbz2     uint16
}

type aceHeader struct {
	aceType  uint8
	aceFlags uint8
	aceSize  uint16
}

type daclACE struct {
	aceType uint8
	mask    uint32
	sid     string
}

func sidString(t *testing.T, sid *syscall.SID) string {
	t.Helper()
	var value *uint16
	ok, _, callErr := procConvertSidToStringSidW.Call(
		uintptr(unsafe.Pointer(sid)),
		uintptr(unsafe.Pointer(&value)),
	)
	if ok == 0 {
		t.Fatalf("ConvertSidToStringSidW: %v", callErr)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(value)))
	return utf16PtrToString(value)
}

// readPipeDACL opens the named pipe and returns its DACL ACEs plus whether the
// DACL is protected. The open uses READ_CONTROL only; it consumes one pending
// pipe instance but does not need to carry protocol frames.
func readPipeDACL(t *testing.T, name string) ([]daclACE, bool) {
	t.Helper()
	path, err := syscall.UTF16PtrFromString(pipePath(name))
	if err != nil {
		t.Fatalf("pipe path: %v", err)
	}
	handle, err := syscall.CreateFile(path, readControl, 0, nil, syscall.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatalf("open pipe for ACL inspection: %v", err)
	}
	defer syscall.CloseHandle(handle)

	var descriptor uintptr
	result, _, callErr := procGetSecurityInfo.Call(
		uintptr(handle),
		seKernelObject,
		daclSecurityInformation,
		0, 0, 0, 0,
		uintptr(unsafe.Pointer(&descriptor)),
	)
	if result != 0 {
		t.Fatalf("GetSecurityInfo: %v", callErr)
	}
	if descriptor == 0 {
		t.Fatal("GetSecurityInfo returned a nil descriptor")
	}
	defer procLocalFree.Call(descriptor)

	control := *(*uint16)(unsafe.Pointer(descriptor + 2))
	protected := control&seDaclProtected != 0

	var present int32
	var defaulted int32
	var dacl uintptr
	ok, _, callErr := procGetSecurityDescriptorDacl.Call(
		descriptor,
		uintptr(unsafe.Pointer(&present)),
		uintptr(unsafe.Pointer(&dacl)),
		uintptr(unsafe.Pointer(&defaulted)),
	)
	if ok == 0 {
		t.Fatalf("GetSecurityDescriptorDacl: %v", callErr)
	}
	if present == 0 || dacl == 0 {
		t.Fatal("pipe DACL is not present")
	}

	header := (*aclHeader)(unsafe.Pointer(dacl))
	entries := make([]daclACE, 0, header.aceCount)
	offset := unsafe.Sizeof(aclHeader{})
	for i := 0; i < int(header.aceCount); i++ {
		ace := (*aceHeader)(unsafe.Pointer(dacl + offset))
		if ace.aceSize < 8 {
			t.Fatalf("ACE %d has short size %d", i, ace.aceSize)
		}
		mask := *(*uint32)(unsafe.Pointer(dacl + offset + 4))
		sid := (*syscall.SID)(unsafe.Pointer(dacl + offset + 8))
		entries = append(entries, daclACE{aceType: ace.aceType, mask: mask, sid: sidString(t, sid)})
		offset += uintptr(ace.aceSize)
	}
	return entries, protected
}

func TestNamedPipeSDDLBranches(t *testing.T) {
	userSID := "S-1-5-21-1111111111-2222222222-3333333333-1001"
	sddl := namedPipeSDDL(userSID)
	for _, want := range []string{
		"O:" + userSID,
		"G:" + userSID,
		"D:P",
		"(A;;GA;;;SY)",
		"(A;;GA;;;" + userSID + ")",
	} {
		if !strings.Contains(sddl, want) {
			t.Fatalf("SDDL %q does not contain %q", sddl, want)
		}
	}
	for _, broad := range []string{";;;WD)", ";;;AN)", ";;;BU)", ";;;AU)"} {
		if strings.Contains(sddl, broad) {
			t.Fatalf("SDDL %q grants broad SID %q", sddl, broad)
		}
	}
	systemSDDL := namedPipeSDDL(localSystemSID)
	if strings.Count(systemSDDL, "(A;;GA;;;SY)") != 1 {
		t.Fatalf("SYSTEM-only SDDL must have exactly one SYSTEM ACE: %q", systemSDDL)
	}
	if strings.Count(systemSDDL, "(A;;GA;;;") != 1 {
		t.Fatalf("SYSTEM-only SDDL must not duplicate the current-user ACE: %q", systemSDDL)
	}
}

func TestNamedPipeACL(t *testing.T) {
	name := fmt.Sprintf("mf-acl-test-%d", os.Getpid())
	listener, err := listenNamedPipe(name)
	if err != nil {
		t.Fatalf("listen named pipe with ACL: %v", err)
	}
	defer listener.Close()

	entries, protected := readPipeDACL(t, name)
	if !protected {
		t.Fatal("pipe DACL is not protected; inherited ACEs could grant Everyone")
	}
	userSID, err := currentUserSIDString()
	if err != nil {
		t.Fatalf("current user SID: %v", err)
	}
	seen := map[string]bool{}
	for _, entry := range entries {
		if entry.aceType != accessAllowedAceType {
			t.Fatalf("unexpected ACE type %d", entry.aceType)
		}
		if entry.mask == 0 {
			t.Fatalf("ACE for %s has an empty access mask", entry.sid)
		}
		seen[entry.sid] = true
		switch entry.sid {
		case "S-1-1-0":
			t.Fatal("pipe DACL grants Everyone (S-1-1-0)")
		case "S-1-5-7":
			t.Fatal("pipe DACL grants ANONYMOUS LOGON (S-1-5-7)")
		}
	}
	if !seen[localSystemSID] {
		t.Fatalf("pipe DACL does not grant LOCAL SYSTEM: %v", entries)
	}
	if !seen[userSID] {
		t.Fatalf("pipe DACL does not grant the current user %s: %v", userSID, entries)
	}
	if len(entries) > 2 {
		t.Fatalf("pipe DACL grants more than the current user and SYSTEM: %v", entries)
	}

	// The READ_CONTROL open above connected one pending instance; drain it so the
	// accept loop can publish the next instance before the positive-path dial.
	inspection, err := listener.Accept()
	if err != nil {
		t.Fatalf("accept ACL inspection connection: %v", err)
	}
	_ = inspection.Close()

	// The hardened DACL must not break the same-user client path.
	conn, err := dialNamedPipe(name, 2*time.Second)
	if err != nil {
		t.Fatalf("current user cannot open the hardened pipe: %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("close pipe client: %v", err)
	}

	// Evidence-friendly rendering for the test log.
	parts := make([]string, 0, len(entries))
	for _, entry := range entries {
		parts = append(parts, fmt.Sprintf("%s mask=0x%x", entry.sid, entry.mask))
	}
	t.Logf("pipe DACL protected=%v: %s", protected, strings.Join(parts, ", "))
}
