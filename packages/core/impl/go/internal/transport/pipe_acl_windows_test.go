//go:build windows

package transport

import (
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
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
	genericRead             = 0x80000000
	seDaclProtected         = 0x1000
	accessAllowedAceType    = 0

	testTokenAssignPrimary     = 0x0001
	testTokenDuplicate         = 0x0002
	testTokenImpersonate       = 0x0004
	testTokenQuery             = 0x0008
	testTokenAllAccess         = 0x000F01FF
	testDisableMaxPrivilege    = 0x00000001
	testSecurityImpersonation  = 2
	testTokenImpersonationType = 2
)

var (
	procGetSecurityInfo           = advapi32.NewProc("GetSecurityInfo")
	procGetSecurityDescriptorDacl = advapi32.NewProc("GetSecurityDescriptorDacl")
	procConvertStringSidToSidW    = advapi32.NewProc("ConvertStringSidToSidW")
	procCreateRestrictedToken     = advapi32.NewProc("CreateRestrictedToken")
	procDuplicateTokenEx          = advapi32.NewProc("DuplicateTokenEx")
	procImpersonateLoggedOnUser   = advapi32.NewProc("ImpersonateLoggedOnUser")
	procRevertToSelf              = advapi32.NewProc("RevertToSelf")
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

type sidAndAttributes struct {
	sid        *syscall.SID
	attributes uint32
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
	var handle syscall.Handle
	deadline := time.Now().Add(2 * time.Second)
	for {
		path, err := syscall.UTF16PtrFromString(pipePath(name))
		if err != nil {
			t.Fatalf("pipe path: %v", err)
		}
		h, err := syscall.CreateFile(path, readControl, 0, nil, syscall.OPEN_EXISTING, 0, 0)
		if err == nil {
			handle = h
			break
		}
		if errno, ok := err.(syscall.Errno); !ok || (errno != errorPipeBusy && errno != syscall.ERROR_FILE_NOT_FOUND) {
			t.Fatalf("open pipe for ACL inspection: %v", err)
		}
		if time.Now().After(deadline) {
			t.Fatalf("open pipe for ACL inspection: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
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

	descriptorPtr := *(*unsafe.Pointer)(unsafe.Pointer(&descriptor))
	control := *(*uint16)(unsafe.Add(descriptorPtr, 2))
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

	daclPtr := *(*unsafe.Pointer)(unsafe.Pointer(&dacl))
	header := (*aclHeader)(daclPtr)
	entries := make([]daclACE, 0, header.aceCount)
	offset := unsafe.Sizeof(aclHeader{})
	for i := 0; i < int(header.aceCount); i++ {
		ace := (*aceHeader)(unsafe.Add(daclPtr, offset))
		if ace.aceSize < 8 {
			t.Fatalf("ACE %d has short size %d", i, ace.aceSize)
		}
		mask := *(*uint32)(unsafe.Add(daclPtr, offset+4))
		sid := (*syscall.SID)(unsafe.Add(daclPtr, offset+8))
		entries = append(entries, daclACE{aceType: ace.aceType, mask: mask, sid: sidString(t, sid)})
		offset += uintptr(ace.aceSize)
	}
	return entries, protected
}

func assertAclEntries(t *testing.T, entries []daclACE, protected bool, userSID string) {
	t.Helper()
	if !protected {
		t.Fatal("pipe DACL is not protected; inherited ACEs could grant Everyone")
	}
	seen := map[string]bool{}
	for _, entry := range entries {
		if entry.aceType != accessAllowedAceType {
			t.Fatalf("unexpected ACE type %d", entry.aceType)
		}
		if entry.mask&0x1f01ff != 0x1f01ff {
			t.Fatalf("ACE for %s is not full control (mask=0x%x)", entry.sid, entry.mask)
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
	if len(seen) > 2 || len(entries) > 2 {
		t.Fatalf("pipe DACL grants more than the current user and SYSTEM: %v", entries)
	}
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

func startAcceptDrainer(listener net.Listener) chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	return done
}

func TestNamedPipeACL(t *testing.T) {
	name := fmt.Sprintf("mf-acl-test-%d", os.Getpid())
	listener, err := listenNamedPipe(name)
	if err != nil {
		t.Fatalf("listen named pipe with ACL: %v", err)
	}
	acceptDone := startAcceptDrainer(listener)
	defer func() {
		_ = listener.Close()
		<-acceptDone
	}()

	userSID, err := currentUserSIDString()
	if err != nil {
		t.Fatalf("current user SID: %v", err)
	}

	entries, protected := readPipeDACL(t, name)
	assertAclEntries(t, entries, protected, userSID)

	// The hardened DACL must not break the same-user client path.
	conn, err := dialNamedPipe(name, 2*time.Second)
	if err != nil {
		t.Fatalf("current user cannot open the hardened pipe: %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("close pipe client: %v", err)
	}

	// A new pipe instance created by the accept loop must carry the same
	// protected DACL, not fall back to the process default.
	nextEntries, nextProtected := readPipeDACL(t, name)
	assertAclEntries(t, nextEntries, nextProtected, userSID)

	parts := make([]string, 0, len(entries))
	for _, entry := range entries {
		parts = append(parts, fmt.Sprintf("%s mask=0x%x", entry.sid, entry.mask))
	}
	t.Logf("pipe DACL protected=%v: %s", protected, strings.Join(parts, ", "))
}

func restrictedToken(t *testing.T, restrictSID string) syscall.Token {
	t.Helper()
	process, err := syscall.GetCurrentProcess()
	if err != nil {
		t.Fatalf("get current process: %v", err)
	}
	var base syscall.Token
	if err := syscall.OpenProcessToken(
		process,
		testTokenAssignPrimary|testTokenDuplicate|testTokenQuery,
		&base,
	); err != nil {
		t.Fatalf("open process token: %v", err)
	}
	defer base.Close()

	sidText, err := syscall.UTF16PtrFromString(restrictSID)
	if err != nil {
		t.Fatalf("encode restricting SID: %v", err)
	}
	var sid *syscall.SID
	ok, _, callErr := procConvertStringSidToSidW.Call(
		uintptr(unsafe.Pointer(sidText)),
		uintptr(unsafe.Pointer(&sid)),
	)
	if ok == 0 {
		t.Fatalf("ConvertStringSidToSidW %s: %v", restrictSID, callErr)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(sid)))

	restrict := sidAndAttributes{sid: sid}
	var restricted syscall.Token
	ok, _, callErr = procCreateRestrictedToken.Call(
		uintptr(base),
		testDisableMaxPrivilege,
		0, 0,
		0, 0,
		1, uintptr(unsafe.Pointer(&restrict)),
		uintptr(unsafe.Pointer(&restricted)),
	)
	if ok == 0 {
		t.Fatalf("CreateRestrictedToken with restricting SID %s: %v", restrictSID, callErr)
	}
	defer syscall.CloseHandle(syscall.Handle(restricted))

	var impersonation syscall.Token
	ok, _, callErr = procDuplicateTokenEx.Call(
		uintptr(restricted),
		testTokenAllAccess,
		0,
		testSecurityImpersonation,
		testTokenImpersonationType,
		uintptr(unsafe.Pointer(&impersonation)),
	)
	if ok == 0 {
		t.Fatalf("DuplicateTokenEx: %v", callErr)
	}
	return impersonation
}

// openPipeWithToken impersonates the supplied token on a locked OS thread and
// attempts a real client open. A zero token means the process token.
func openPipeWithToken(t *testing.T, name string, token syscall.Token, access uint32) error {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if token != 0 {
		ok, _, callErr := procImpersonateLoggedOnUser.Call(uintptr(token))
		if ok == 0 {
			t.Fatalf("ImpersonateLoggedOnUser: %v", callErr)
		}
		defer procRevertToSelf.Call()
	}
	path, err := syscall.UTF16PtrFromString(pipePath(name))
	if err != nil {
		t.Fatalf("pipe path: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		handle, err := syscall.CreateFile(path, access, 0, nil, syscall.OPEN_EXISTING, 0, 0)
		if err == nil {
			return syscall.CloseHandle(handle)
		}
		// The accept loop publishes the next instance asynchronously after the
		// previous client. Retry while no instance is available; any other
		// error (notably ERROR_ACCESS_DENIED) is the result under test.
		if errno, ok := err.(syscall.Errno); !ok || (errno != errorPipeBusy && errno != syscall.ERROR_FILE_NOT_FOUND) {
			return err
		}
		if time.Now().After(deadline) {
			return err
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestNamedPipeACLRestrictedTokens proves the protected DACL is enforced, not
// just written: a real CreateFile open by the current user and by a SYSTEM
// restricted token succeeds, while real opens by tokens restricted to
// Everyone, ANONYMOUS LOGON and BUILTIN\Users fail with ERROR_ACCESS_DENIED.
func TestNamedPipeACLRestrictedTokens(t *testing.T) {
	name := fmt.Sprintf("mf-acl-deny-%d", os.Getpid())
	listener, err := listenNamedPipe(name)
	if err != nil {
		t.Fatalf("listen named pipe with ACL: %v", err)
	}
	acceptDone := startAcceptDrainer(listener)
	defer func() {
		_ = listener.Close()
		<-acceptDone
	}()

	conn, err := dialNamedPipe(name, 2*time.Second)
	if err != nil {
		t.Fatalf("current user cannot open the hardened pipe: %v", err)
	}
	_ = conn.Close()

	// Control: the same restricted-token machinery with an authorized SID
	// (SYSTEM) must be able to open. This isolates a DACL denial from a broken
	// impersonation harness.
	systemToken := restrictedToken(t, localSystemSID)
	defer systemToken.Close()
	if err := openPipeWithToken(t, name, systemToken, genericRead); err != nil {
		t.Fatalf("SYSTEM-restricted token should open the hardened pipe: %v", err)
	}

	for _, unauthorized := range []string{"S-1-1-0", "S-1-5-7", "S-1-5-32-545"} {
		token := restrictedToken(t, unauthorized)
		err := openPipeWithToken(t, name, token, genericRead)
		_ = token.Close()
		if !errors.Is(err, syscall.ERROR_ACCESS_DENIED) {
			t.Fatalf("token restricted to %s opened the hardened pipe: got %v, want ERROR_ACCESS_DENIED", unauthorized, err)
		}
		t.Logf("restricted token %s denied with %v", unauthorized, err)
	}
}
