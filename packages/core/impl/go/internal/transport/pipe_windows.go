//go:build windows

package transport

// Minimal Windows named-pipe transport for the P2 profile. It reuses the same
// frame codec, hello handshake and envelope admission as the loopback binding;
// only the byte stream differs.
//
// Scope limits (stated in docs/transport-v0.md, not hidden):
//   - byte-mode named pipes with PIPE_REJECT_REMOTE_CLIENTS and an explicit
//     protected DACL that grants full control only to the current user and
//     LOCAL SYSTEM; Everyone and ANONYMOUS LOGON are not granted;
//   - SetDeadline/SetReadDeadline/SetWriteDeadline are no-ops (synchronous
//     ReadFile/WriteFile cannot be cancelled with a deadline);
//   - Windows caps one pipe name at 255 concurrent instances, so the bench runs
//     1/100 and reports 1000 as NOT_IMPLEMENTED instead of faking it.

import (
	"fmt"
	"io"
	"net"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	pipeAccessDuplex       = 0x00000003
	pipeRejectRemote       = 0x00000008 // dwPipeMode: PIPE_REJECT_REMOTE_CLIENTS
	pipeTypeByte           = 0x00000000
	pipeReadmodeByte       = 0x00000000
	pipeWait               = 0x00000000
	pipeUnlimitedInstances = 255
	errorPipeBusy          = syscall.Errno(231)
	errorPipeConnected     = syscall.Errno(535)
	errorNoData            = syscall.Errno(232)
	errorPipeNotConnected  = syscall.Errno(233)
)

var (
	kernel32             = syscall.NewLazyDLL("kernel32.dll")
	procCreateNamedPipeW = kernel32.NewProc("CreateNamedPipeW")
	procConnectNamedPipe = kernel32.NewProc("ConnectNamedPipe")
)

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

func pipePath(name string) string { return `\\.\pipe\` + name }

func createPipeInstance(name string, security *pipeSecurity) (syscall.Handle, error) {
	ptr, err := syscall.UTF16PtrFromString(pipePath(name))
	if err != nil {
		return syscall.InvalidHandle, err
	}
	var securityAttributes uintptr
	if security != nil {
		securityAttributes = uintptr(unsafe.Pointer(&security.attributes))
	}
	r1, _, e1 := procCreateNamedPipeW.Call(
		uintptr(unsafe.Pointer(ptr)),
		uintptr(pipeAccessDuplex),
		uintptr(pipeTypeByte|pipeReadmodeByte|pipeWait|pipeRejectRemote),
		uintptr(pipeUnlimitedInstances),
		64*1024, 64*1024, 0, securityAttributes,
	)
	if syscall.Handle(r1) == syscall.InvalidHandle {
		return syscall.InvalidHandle, e1
	}
	return syscall.Handle(r1), nil
}

func connectPipe(handle syscall.Handle) error {
	r1, _, e1 := procConnectNamedPipe.Call(uintptr(handle), 0)
	if r1 != 0 {
		return nil
	}
	if errno, ok := e1.(syscall.Errno); ok && errno == errorPipeConnected {
		return nil
	}
	return e1
}

type pipeConn struct {
	handle syscall.Handle
	addr   pipeAddr
	once   sync.Once
	err    error
}

func (c *pipeConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	var n uint32
	err := syscall.ReadFile(c.handle, p, &n, nil)
	if err != nil {
		if err == syscall.ERROR_BROKEN_PIPE || err == errorNoData || err == errorPipeNotConnected {
			return int(n), io.EOF
		}
		return int(n), err
	}
	return int(n), nil
}

func (c *pipeConn) Write(p []byte) (int, error) {
	var n uint32
	err := syscall.WriteFile(c.handle, p, &n, nil)
	return int(n), err
}

func (c *pipeConn) Close() error {
	c.once.Do(func() { c.err = syscall.CloseHandle(c.handle) })
	return c.err
}

func (c *pipeConn) LocalAddr() net.Addr  { return c.addr }
func (c *pipeConn) RemoteAddr() net.Addr { return c.addr }

func (c *pipeConn) SetDeadline(time.Time) error      { return nil }
func (c *pipeConn) SetReadDeadline(time.Time) error  { return nil }
func (c *pipeConn) SetWriteDeadline(time.Time) error { return nil }

type pipeListener struct {
	name     string
	addr     pipeAddr
	conns    chan net.Conn
	closed   chan struct{}
	once     sync.Once
	wg       sync.WaitGroup
	security *pipeSecurity
}

func listenNamedPipe(name string) (net.Listener, error) {
	security, err := newPipeSecurity()
	if err != nil {
		return nil, fmt.Errorf("named pipe ACL for %q: %w", name, err)
	}
	first, err := createPipeInstance(name, security)
	if err != nil {
		security.free()
		return nil, fmt.Errorf("create named pipe %q: %w", name, err)
	}
	listener := &pipeListener{
		name:     name,
		addr:     pipeAddr(pipePath(name)),
		conns:    make(chan net.Conn),
		closed:   make(chan struct{}),
		security: security,
	}
	listener.wg.Add(1)
	go listener.acceptLoop(first)
	return listener, nil
}

func (l *pipeListener) acceptLoop(first syscall.Handle) {
	defer l.wg.Done()
	handle := first
	for {
		select {
		case <-l.closed:
			_ = syscall.CloseHandle(handle)
			return
		default:
		}
		if err := connectPipe(handle); err != nil {
			_ = syscall.CloseHandle(handle)
			if isClosed(l.closed) {
				return
			}
			handle = l.nextInstance()
			if handle == syscall.InvalidHandle {
				return
			}
			continue
		}
		conn := &pipeConn{handle: handle, addr: l.addr}
		select {
		case l.conns <- conn:
		case <-l.closed:
			_ = conn.Close()
			return
		}
		handle = l.nextInstance()
		if handle == syscall.InvalidHandle {
			return
		}
	}
}

func (l *pipeListener) nextInstance() syscall.Handle {
	for {
		if isClosed(l.closed) {
			return syscall.InvalidHandle
		}
		handle, err := createPipeInstance(l.name, l.security)
		if err == nil {
			return handle
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	case conn := <-l.conns:
		return conn, nil
	}
}

// Close stops the accept loop. A pending ConnectNamedPipe cannot be cancelled
// without overlapped I/O, so Close dials the pipe once to wake it; that dummy
// connection is closed immediately.
func (l *pipeListener) Close() error {
	l.once.Do(func() {
		close(l.closed)
		go func() {
			conn, err := dialNamedPipe(l.name, time.Second)
			if err == nil {
				_ = conn.Close()
			}
		}()
	})
	l.wg.Wait()
	l.security.free()
	return nil
}

func (l *pipeListener) Addr() net.Addr { return l.addr }

func dialNamedPipe(name string, timeout time.Duration) (net.Conn, error) {
	ptr, err := syscall.UTF16PtrFromString(pipePath(name))
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	for {
		handle, err := syscall.CreateFile(
			ptr,
			syscall.GENERIC_READ|syscall.GENERIC_WRITE,
			0,
			nil,
			syscall.OPEN_EXISTING,
			0,
			0,
		)
		if err == nil {
			return &pipeConn{handle: handle, addr: pipeAddr(pipePath(name))}, nil
		}
		if errno, ok := err.(syscall.Errno); !ok || (errno != errorPipeBusy && errno != syscall.ERROR_FILE_NOT_FOUND) {
			return nil, fmt.Errorf("dial named pipe %q: %w", name, err)
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("dial named pipe %q: timeout after %s", name, timeout)
		}
		time.Sleep(time.Millisecond)
	}
}

func isClosed(ch chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}
