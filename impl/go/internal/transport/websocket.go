package transport

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Minimal RFC 6455 WebSocket transport used by the WSS/TLS slice. One
// WebSocket binary message carries bytes of the mf/0 frame stream; the mf frame
// codec is unchanged. Text frames are rejected, control frames are handled, and
// client-to-server frames must be masked.
//
// This is a same-host test/P2 transport, not a general WebSocket server: no
// extensions (permessage-deflate) are negotiated and HTTP bodies are not
// supported.

const (
	wsGUID           = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	maxWSMessage     = MaxFrameBytes + 4096
	wsOpContinuation = 0x0
	wsOpText         = 0x1
	wsOpBinary       = 0x2
	wsOpClose        = 0x8
	wsOpPing         = 0x9
	wsOpPong         = 0xa
)

type wsConn struct {
	conn      net.Conn
	reader    *bufio.Reader
	client    bool
	writeMu   sync.Mutex
	readBuf   []byte
	closeSent bool
	closed    bool
}

func acceptKeyOf(key string) string {
	sum := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func writeAllConn(conn net.Conn, data []byte) error {
	for len(data) > 0 {
		n, err := conn.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func (c *wsConn) writeFrame(opcode byte, payload []byte, fin bool) error {
	if len(payload) > maxWSMessage {
		return &Error{Code: "E_TOO_LARGE", Message: "websocket payload exceeds limit"}
	}
	first := opcode & 0x0f
	if fin {
		first |= 0x80
	}
	masked := c.client
	header := make([]byte, 0, 14)
	header = append(header, first)
	maskBit := byte(0)
	if masked {
		maskBit = 0x80
	}
	switch {
	case len(payload) < 126:
		header = append(header, maskBit|byte(len(payload)))
	case len(payload) <= 0xffff:
		header = append(header, maskBit|126, 0, 0)
		binary.BigEndian.PutUint16(header[len(header)-2:], uint16(len(payload)))
	default:
		header = append(header, maskBit|127, 0, 0, 0, 0, 0, 0, 0, 0)
		binary.BigEndian.PutUint32(header[len(header)-8:], uint32(len(payload)>>32))
		binary.BigEndian.PutUint32(header[len(header)-4:], uint32(len(payload)))
	}
	frame := make([]byte, 0, len(header)+4+len(payload))
	frame = append(frame, header...)
	if masked {
		var mask [4]byte
		if _, err := rand.Read(mask[:]); err != nil {
			return err
		}
		frame = append(frame, mask[:]...)
		maskedPayload := make([]byte, len(payload))
		for i := range payload {
			maskedPayload[i] = payload[i] ^ mask[i&3]
		}
		frame = append(frame, maskedPayload...)
	} else {
		frame = append(frame, payload...)
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return writeAllConn(c.conn, frame)
}

func (c *wsConn) sendClose(code uint16, reason string) {
	if c.closeSent {
		return
	}
	c.closeSent = true
	body := make([]byte, 2+len(reason))
	binary.BigEndian.PutUint16(body, code)
	copy(body[2:], reason)
	_ = c.writeFrame(wsOpClose, body, true)
}

// Read returns the mf frame stream bytes carried by binary WebSocket messages.
func (c *wsConn) Read(p []byte) (int, error) {
	for len(c.readBuf) == 0 {
		message, err := c.readMessage()
		if err != nil {
			return 0, err
		}
		c.readBuf = message
	}
	n := copy(p, c.readBuf)
	c.readBuf = c.readBuf[n:]
	return n, nil
}

func (c *wsConn) readFrame() (opcode byte, fin bool, payload []byte, err error) {
	var head [2]byte
	if _, err = io.ReadFull(c.reader, head[:]); err != nil {
		return 0, false, nil, err
	}
	fin = head[0]&0x80 != 0
	if head[0]&0x70 != 0 {
		return 0, false, nil, &Error{Code: "E_PROTO", Message: "websocket reserved bits set"}
	}
	opcode = head[0] & 0x0f
	masked := head[1]&0x80 != 0
	length := int64(head[1] & 0x7f)
	if opcode >= 0x8 && (!fin || length > 125) {
		return 0, false, nil, &Error{Code: "E_PROTO", Message: "invalid websocket control frame"}
	}
	switch length {
	case 126:
		var ext [2]byte
		if _, err = io.ReadFull(c.reader, ext[:]); err != nil {
			return 0, false, nil, err
		}
		length = int64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err = io.ReadFull(c.reader, ext[:]); err != nil {
			return 0, false, nil, err
		}
		high := binary.BigEndian.Uint32(ext[:4])
		if high != 0 {
			return 0, false, nil, &Error{Code: "E_TOO_LARGE", Message: "websocket payload exceeds limit"}
		}
		length = int64(binary.BigEndian.Uint32(ext[4:]))
	}
	if length > maxWSMessage {
		return 0, false, nil, &Error{Code: "E_TOO_LARGE", Message: "websocket payload exceeds limit"}
	}
	if c.client && masked {
		return 0, false, nil, &Error{Code: "E_PROTO", Message: "server frame is masked"}
	}
	if !c.client && !masked {
		return 0, false, nil, &Error{Code: "E_PROTO", Message: "client frame is not masked"}
	}
	var mask [4]byte
	if masked {
		if _, err = io.ReadFull(c.reader, mask[:]); err != nil {
			return 0, false, nil, err
		}
	}
	payload = make([]byte, length)
	if _, err = io.ReadFull(c.reader, payload); err != nil {
		return 0, false, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i&3]
		}
	}
	return opcode, fin, payload, nil
}

func (c *wsConn) readMessage() ([]byte, error) {
	var message []byte
	var started bool
	for {
		opcode, fin, payload, err := c.readFrame()
		if err != nil {
			return nil, err
		}
		switch opcode {
		case wsOpClose:
			c.sendClose(1000, "")
			c.closed = true
			return nil, io.EOF
		case wsOpPing:
			_ = c.writeFrame(wsOpPong, payload, true)
			continue
		case wsOpPong:
			continue
		case wsOpText:
			return nil, &Error{Code: "E_PROTO", Message: "text frames are not accepted; mf frames are binary"}
		case wsOpBinary:
			if started {
				return nil, &Error{Code: "E_PROTO", Message: "new message before fragmented message ended"}
			}
			started = true
			message = payload
		case wsOpContinuation:
			if !started {
				return nil, &Error{Code: "E_PROTO", Message: "unexpected continuation frame"}
			}
			message = append(message, payload...)
		default:
			return nil, &Error{Code: "E_PROTO", Message: fmt.Sprintf("unsupported websocket opcode %d", opcode)}
		}
		if len(message) > maxWSMessage {
			return nil, &Error{Code: "E_TOO_LARGE", Message: "websocket message exceeds limit"}
		}
		if fin {
			if !started {
				return nil, &Error{Code: "E_PROTO", Message: "empty websocket message"}
			}
			return message, nil
		}
	}
}

func (c *wsConn) Write(p []byte) (int, error) {
	if err := c.writeFrame(wsOpBinary, p, true); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *wsConn) Close() error {
	c.sendClose(1000, "")
	c.closed = true
	return c.conn.Close()
}

func (c *wsConn) LocalAddr() net.Addr  { return c.conn.LocalAddr() }
func (c *wsConn) RemoteAddr() net.Addr { return c.conn.RemoteAddr() }
func (c *wsConn) SetDeadline(t time.Time) error {
	return c.conn.SetDeadline(t)
}
func (c *wsConn) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}
func (c *wsConn) SetWriteDeadline(t time.Time) error {
	return c.conn.SetWriteDeadline(t)
}

func writeHTTPError(conn net.Conn, status, message string) {
	body := message + "\n"
	_, _ = fmt.Fprintf(conn,
		"HTTP/1.1 %s\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s",
		status, len(body), body)
}

func hasToken(value, token string) bool {
	for _, part := range strings.Split(value, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

// acceptWebSocket performs the server side of the RFC 6455 opening handshake.
// It returns a net.Conn carrying the mf byte stream.
func acceptWebSocket(conn net.Conn, path string, timeout time.Duration) (net.Conn, error) {
	if timeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
	}
	reader := bufio.NewReader(conn)
	request, err := http.ReadRequest(reader)
	if err != nil {
		return nil, &Error{Code: "E_PROTO", Message: "invalid websocket HTTP request: " + err.Error()}
	}
	defer request.Body.Close()
	if request.Method != http.MethodGet {
		writeHTTPError(conn, "405 Method Not Allowed", "Method Not Allowed")
		return nil, &Error{Code: "E_PROTO", Message: "websocket upgrade must be GET"}
	}
	if request.URL.Path != path {
		writeHTTPError(conn, "404 Not Found", "Not Found")
		return nil, &Error{Code: "E_PROTO", Message: "websocket path " + request.URL.Path + " is not " + path}
	}
	if !hasToken(request.Header.Get("Upgrade"), "websocket") || !hasToken(request.Header.Get("Connection"), "upgrade") {
		writeHTTPError(conn, "400 Bad Request", "Bad Request")
		return nil, &Error{Code: "E_PROTO", Message: "missing websocket upgrade headers"}
	}
	if request.Header.Get("Sec-WebSocket-Version") != "13" {
		writeHTTPError(conn, "426 Upgrade Required", "Upgrade Required")
		return nil, &Error{Code: "E_PROTO", Message: "unsupported websocket version"}
	}
	key := request.Header.Get("Sec-WebSocket-Key")
	decoded, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(decoded) != 16 {
		writeHTTPError(conn, "400 Bad Request", "Bad Request")
		return nil, &Error{Code: "E_PROTO", Message: "invalid sec-websocket-key"}
	}
	response := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + acceptKeyOf(key) + "\r\n\r\n"
	if err := writeAllConn(conn, []byte(response)); err != nil {
		return nil, err
	}
	_ = conn.SetReadDeadline(time.Time{})
	return &wsConn{conn: conn, reader: reader}, nil
}

// dialWebSocket performs the client side of the RFC 6455 opening handshake on
// an already connected (and, for wss, TLS-wrapped) connection.
func dialWebSocket(conn net.Conn, host, path string, timeout time.Duration) (net.Conn, error) {
	keyBytes := make([]byte, 16)
	if _, err := rand.Read(keyBytes); err != nil {
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(keyBytes)
	if timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}
	request := "GET " + path + " HTTP/1.1\r\n" +
		"Host: " + host + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"
	if err := writeAllConn(conn, []byte(request)); err != nil {
		return nil, err
	}
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	if err != nil {
		return nil, &Error{Code: "E_PROTO", Message: "invalid websocket upgrade response: " + err.Error()}
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusSwitchingProtocols {
		return nil, &Error{Code: "E_PROTO", Message: "websocket upgrade rejected: " + response.Status}
	}
	if !hasToken(response.Header.Get("Upgrade"), "websocket") || !hasToken(response.Header.Get("Connection"), "upgrade") {
		return nil, &Error{Code: "E_PROTO", Message: "101 response is missing websocket upgrade headers"}
	}
	if response.Header.Get("Sec-WebSocket-Accept") != acceptKeyOf(key) {
		return nil, &Error{Code: "E_PROTO", Message: "101 response has a wrong Sec-WebSocket-Accept"}
	}
	_ = conn.SetDeadline(time.Time{})
	return &wsConn{conn: conn, reader: reader, client: true}, nil
}

var _ net.Conn = (*wsConn)(nil)
