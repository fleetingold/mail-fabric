//go:build windows

package transport

// Windows named-pipe DACL construction. The pipe is created with an explicit,
// protected DACL that grants full control only to the current user and LOCAL
// SYSTEM. Everyone (WD) and ANONYMOUS LOGON (AN) are not present, inherited
// ACEs are disabled, and the pipe keeps PIPE_REJECT_REMOTE_CLIENTS. Any failure
// to build the descriptor fails the listener instead of falling back to the
// process default DACL.

import (
	"fmt"
	"syscall"
	"unsafe"
)

const (
	tokenQuery              = 0x0008
	sddlRevision1           = 1
	localSystemSID          = "S-1-5-18"
	securityDescriptorOwner = "O:"
	securityDescriptorGroup = "G:"
	securityDescriptorDACL  = "D:"
)

var (
	advapi32                                                 = syscall.NewLazyDLL("advapi32.dll")
	procConvertSidToStringSidW                               = advapi32.NewProc("ConvertSidToStringSidW")
	procConvertStringSecurityDescriptorToSecurityDescriptorW = advapi32.NewProc(
		"ConvertStringSecurityDescriptorToSecurityDescriptorW",
	)
	procLocalFree = syscall.NewLazyDLL("kernel32.dll").NewProc("LocalFree")
)

type securityAttributes struct {
	length             uint32
	securityDescriptor uintptr
	inheritHandle      int32
}

type pipeSecurity struct {
	attributes securityAttributes
	descriptor uintptr
}

func utf16PtrToString(value *uint16) string {
	if value == nil {
		return ""
	}
	var units []uint16
	for ptr := unsafe.Pointer(value); *(*uint16)(ptr) != 0; ptr = unsafe.Add(ptr, 2) {
		units = append(units, *(*uint16)(ptr))
	}
	return syscall.UTF16ToString(units)
}

// currentUserSIDString returns the token user SID as an SDDL SID string.
func currentUserSIDString() (string, error) {
	var token syscall.Token
	process, err := syscall.GetCurrentProcess()
	if err != nil {
		return "", fmt.Errorf("get current process: %w", err)
	}
	if err := syscall.OpenProcessToken(process, tokenQuery, &token); err != nil {
		return "", fmt.Errorf("open process token: %w", err)
	}
	defer token.Close()

	var needed uint32
	_ = syscall.GetTokenInformation(token, syscall.TokenUser, nil, 0, &needed)
	if needed == 0 {
		return "", fmt.Errorf("query token user size returned 0")
	}
	buffer := make([]byte, needed)
	if err := syscall.GetTokenInformation(token, syscall.TokenUser, &buffer[0], needed, &needed); err != nil {
		return "", fmt.Errorf("get token user: %w", err)
	}
	user := (*syscall.Tokenuser)(unsafe.Pointer(&buffer[0]))
	if user.User.Sid == nil {
		return "", fmt.Errorf("token user SID is nil")
	}
	var sidString *uint16
	ok, _, callErr := procConvertSidToStringSidW.Call(
		uintptr(unsafe.Pointer(user.User.Sid)),
		uintptr(unsafe.Pointer(&sidString)),
	)
	if ok == 0 {
		return "", fmt.Errorf("convert user SID: %w", callErr)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(sidString)))
	return utf16PtrToString(sidString), nil
}

func namedPipeSDDL(userSID string) string {
	allowSystem := "(A;;GA;;;SY)"
	allowUser := fmt.Sprintf("(A;;GA;;;%s)", userSID)
	dacl := allowSystem + allowUser
	if userSID == localSystemSID {
		dacl = allowSystem
	}
	return securityDescriptorOwner + userSID + securityDescriptorGroup + userSID +
		securityDescriptorDACL + "P" + dacl
}

func newPipeSecurity() (*pipeSecurity, error) {
	userSID, err := currentUserSIDString()
	if err != nil {
		return nil, err
	}
	sddl := namedPipeSDDL(userSID)
	text, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return nil, fmt.Errorf("encode pipe SDDL: %w", err)
	}
	var descriptor uintptr
	ok, _, callErr := procConvertStringSecurityDescriptorToSecurityDescriptorW.Call(
		uintptr(unsafe.Pointer(text)),
		uintptr(sddlRevision1),
		uintptr(unsafe.Pointer(&descriptor)),
		0,
	)
	if ok == 0 || descriptor == 0 {
		return nil, fmt.Errorf("convert pipe SDDL %q: %w", sddl, callErr)
	}
	attributes := securityAttributes{
		length:             uint32(unsafe.Sizeof(securityAttributes{})),
		securityDescriptor: descriptor,
		inheritHandle:      0,
	}
	return &pipeSecurity{attributes: attributes, descriptor: descriptor}, nil
}

func (s *pipeSecurity) free() {
	if s != nil && s.descriptor != 0 {
		procLocalFree.Call(s.descriptor)
		s.descriptor = 0
		s.attributes.securityDescriptor = 0
	}
}
