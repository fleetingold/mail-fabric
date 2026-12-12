// Go quic-go interop peer for the Node QUIC feature harness (opt-in, test-only).
//
// Subcommands:
//
//	interop server <cert.pem> <key.pem>   listen on 127.0.0.1:0, print "LISTEN <port>"
//	interop client <addr> <envelope.json> connect, send one mf/0 frame, verify echo
//
// One bidirectional stream per connection; one mf/0 frame (4-byte big-endian
// length + strict JSON) in each direction. The peer echoes the envelope and
// adds an `interop` top-level field (the frozen envelope parser ignores unknown
// top-level fields). ALPN is "mf/0". This is transport framing interop only —
// no signature, trust, admission or journal path is involved.
package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/quic-go/quic-go"
)

const (
	alpn        = "mf/0"
	maxFrameLen = 1 << 20
)

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "FAIL "+format+"\n", args...)
	os.Exit(1)
}

func readFrame(reader io.Reader) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, fmt.Errorf("read frame header: %w", err)
	}
	length := binary.BigEndian.Uint32(header[:])
	if length == 0 || length > maxFrameLen {
		return nil, fmt.Errorf("invalid frame length %d", length)
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(reader, body); err != nil {
		return nil, fmt.Errorf("read frame body: %w", err)
	}
	return body, nil
}

func writeFrame(writer io.Writer, body []byte) error {
	frame := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(body)))
	copy(frame[4:], body)
	_, err := writer.Write(frame)
	return err
}

func parseEnvelope(raw []byte) (map[string]json.RawMessage, error) {
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, fmt.Errorf("envelope is not a JSON object: %w", err)
	}
	for _, key := range []string{"v", "id", "body"} {
		if _, ok := envelope[key]; !ok {
			return nil, fmt.Errorf("envelope is missing %q", key)
		}
	}
	return envelope, nil
}

func envelopeID(envelope map[string]json.RawMessage) string {
	var id string
	_ = json.Unmarshal(envelope["id"], &id)
	return id
}

func echoWithInterop(envelope map[string]json.RawMessage, peer string) ([]byte, error) {
	marker, err := json.Marshal(map[string]string{"peer": peer, "alpn": alpn})
	if err != nil {
		return nil, err
	}
	envelope["interop"] = marker
	return json.Marshal(envelope)
}

func serve(certFile, keyFile string) error {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("load cert: %w", err)
	}
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{alpn},
		MinVersion:   tls.VersionTLS13,
	}, &quic.Config{MaxIdleTimeout: 10 * time.Second})
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	defer listener.Close()
	fmt.Printf("LISTEN %d\n", listener.Addr().(*net.UDPAddr).Port)
	os.Stdout.Sync()

	ctx := context.Background()
	for {
		connection, err := listener.Accept(ctx)
		if err != nil {
			return fmt.Errorf("accept: %w", err)
		}
		go func(connection *quic.Conn) {
			defer connection.CloseWithError(0, "")
			stream, err := connection.AcceptStream(ctx)
			if err != nil {
				fmt.Fprintln(os.Stderr, "accept stream:", err)
				return
			}
			defer stream.Close()
			raw, err := readFrame(stream)
			if err != nil {
				fmt.Fprintln(os.Stderr, "read frame:", err)
				return
			}
			envelope, err := parseEnvelope(raw)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return
			}
			response, err := echoWithInterop(envelope, "go-quic-go")
			if err != nil {
				fmt.Fprintln(os.Stderr, "encode echo:", err)
				return
			}
			if err := writeFrame(stream, response); err != nil {
				fmt.Fprintln(os.Stderr, "write frame:", err)
				return
			}
			if err := stream.Close(); err != nil {
				fmt.Fprintln(os.Stderr, "close stream:", err)
				return
			}
			fmt.Printf("SERVED %s\n", envelopeID(envelope))
			// Keep the connection open briefly so the response is not raced by
			// CONNECTION_CLOSE.
			select {
			case <-connection.Context().Done():
			case <-time.After(5 * time.Second):
			}
		}(connection)
	}
}

func client(addr, envelopeFile string) error {
	raw, err := os.ReadFile(envelopeFile)
	if err != nil {
		return fmt.Errorf("read envelope file: %w", err)
	}
	envelope, err := parseEnvelope(raw)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	connection, err := quic.DialAddr(ctx, addr, &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{alpn},
		MinVersion:         tls.VersionTLS13,
	}, &quic.Config{MaxIdleTimeout: 10 * time.Second})
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer connection.CloseWithError(0, "")
	stream, err := connection.OpenStreamSync(ctx)
	if err != nil {
		return fmt.Errorf("open stream: %w", err)
	}
	defer stream.Close()
	if err := writeFrame(stream, raw); err != nil {
		return fmt.Errorf("write frame: %w", err)
	}
	if err := stream.Close(); err != nil {
		return fmt.Errorf("close write side: %w", err)
	}
	responseRaw, err := readFrame(stream)
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	response, err := parseEnvelope(responseRaw)
	if err != nil {
		return err
	}
	var sentID, responseID string
	if err := json.Unmarshal(envelope["id"], &sentID); err != nil {
		return fmt.Errorf("sent envelope id is not a string: %w", err)
	}
	if err := json.Unmarshal(response["id"], &responseID); err != nil {
		return fmt.Errorf("response id is not a string: %w", err)
	}
	if responseID != sentID {
		return fmt.Errorf("response id %s != %s", responseID, sentID)
	}
	if string(response["body"]) != string(envelope["body"]) {
		return fmt.Errorf("response body differs from sent envelope")
	}
	var marker map[string]string
	if err := json.Unmarshal(response["interop"], &marker); err != nil {
		return fmt.Errorf("response interop marker missing: %w", err)
	}
	if marker["peer"] != "node-matrixai" || marker["alpn"] != alpn {
		return fmt.Errorf("unexpected interop marker %v", marker)
	}
	fmt.Printf("GOT %s peer=%s alpn=%s\n", responseID, marker["peer"], marker["alpn"])
	fmt.Println("PASS go-quic-go client")
	return nil
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: interop server <cert.pem> <key.pem> | interop client <addr> <envelope.json>")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "server":
		if len(os.Args) != 4 {
			fmt.Fprintln(os.Stderr, "usage: interop server <cert.pem> <key.pem>")
			os.Exit(2)
		}
		err = serve(os.Args[2], os.Args[3])
	case "client":
		if len(os.Args) != 4 {
			fmt.Fprintln(os.Stderr, "usage: interop client <addr> <envelope.json>")
			os.Exit(2)
		}
		err = client(os.Args[2], os.Args[3])
	default:
		fmt.Fprintln(os.Stderr, "unknown mode", os.Args[1])
		os.Exit(2)
	}
	if err != nil {
		fail("%v", err)
	}
}
