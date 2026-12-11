package transport

import (
	"encoding/json"
	"fmt"
	"net"
	"time"
)

// Client is a minimal loopback transport client.
type Client struct {
	conn  net.Conn
	Hello map[string]any
}

// ConnectClient dials endpoint, performs the hello handshake and returns a
// client ready to send envelopes.
func ConnectClient(endpoint string, versionMin, versionMax int, timeout time.Duration) (*Client, error) {
	host, port, err := parseEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port)), timeout)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	client := &Client{conn: conn}
	if err := WriteFrame(conn, map[string]any{
		"type":         "hello",
		"v":            0,
		"version":      map[string]int{"min": versionMin, "max": versionMax},
		"impl":         "go-client",
		"capabilities": []string{"ack", "dedup"},
	}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	raw, err := ReadFrame(conn)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	var frame map[string]any
	if err := json.Unmarshal(raw, &frame); err != nil {
		_ = conn.Close()
		return nil, protoError("hello response is not an object")
	}
	if frame["type"] == "error" {
		_ = conn.Close()
		code, message := frameError(frame)
		return nil, &Error{Code: code, Message: message}
	}
	if frame["type"] != "hello" {
		_ = conn.Close()
		return nil, protoError("server did not answer hello")
	}
	client.Hello = frame
	return client, nil
}

// SendEnvelope sends one envelope frame and returns the response frame. A
// response error frame is returned as both frame and *Error; an ack frame is
// returned with a nil error.
func (c *Client) SendEnvelope(envelope json.RawMessage) (map[string]any, error) {
	_ = c.conn.SetDeadline(time.Now().Add(60 * time.Second))
	if err := WriteFrame(c.conn, map[string]any{
		"type":      "envelope",
		"v":         0,
		"stream_id": 0,
		"envelope":  json.RawMessage(envelope),
	}); err != nil {
		return nil, err
	}
	raw, err := ReadFrame(c.conn)
	if err != nil {
		return nil, err
	}
	var frame map[string]any
	if err := json.Unmarshal(raw, &frame); err != nil {
		return nil, protoError("response is not an object")
	}
	if frame["type"] == "error" {
		code, message := frameError(frame)
		return frame, &Error{Code: code, Message: message}
	}
	return frame, nil
}

// HelloVersion reads the negotiated version from the hello response.
func (c *Client) HelloVersion() map[string]any {
	version, _ := c.Hello["version"].(map[string]any)
	return version
}

// Close closes the client connection.
func (c *Client) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

func frameError(frame map[string]any) (string, string) {
	payload, _ := frame["payload"].(map[string]any)
	code, _ := payload["code"].(string)
	message, _ := payload["message"].(string)
	if code == "" {
		code = "E_PROTO"
	}
	if message == "" {
		message = "transport error"
	}
	return code, message
}
