package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"mailfabric.local/impl-go/internal/transport"
)

type benchClientOptions struct {
	endpoint           string
	caFile             string
	clientCert         string
	clientKey          string
	envelopesFile      string
	connections        int
	messagesPerConn    int
	warmup             int
	connectConcurrency int
	timeout            time.Duration
	outFile            string
}

type benchClientOutput struct {
	OK            bool      `json:"ok"`
	ConnectMS     []float64 `json:"connect_ms"`
	AckMS         []float64 `json:"ack_ms"`
	LoadElapsedMS float64   `json:"load_elapsed_ms"`
	Messages      int       `json:"messages"`
}

func runBenchClient(args []string) error {
	flags := flag.NewFlagSet("client", flag.ContinueOnError)
	var opts benchClientOptions
	flags.StringVar(&opts.endpoint, "endpoint", "", "QUIC endpoint, e.g. quic://127.0.0.1:1234")
	flags.StringVar(&opts.caFile, "ca", "", "pinned server CA PEM")
	flags.StringVar(&opts.clientCert, "client-cert", "", "client certificate PEM")
	flags.StringVar(&opts.clientKey, "client-key", "", "client key PEM")
	flags.StringVar(&opts.envelopesFile, "envelopes", "", "JSONL file of pre-signed envelopes")
	flags.IntVar(&opts.connections, "connections", 1, "number of concurrent connections")
	flags.IntVar(&opts.messagesPerConn, "messages-per-connection", 1, "measured messages per connection")
	flags.IntVar(&opts.warmup, "warmup", 0, "warmup messages sent on one extra connection")
	flags.IntVar(&opts.connectConcurrency, "connect-concurrency", 16, "maximum simultaneous QUIC handshakes")
	flags.DurationVar(&opts.timeout, "timeout", 30*time.Second, "per-connection timeout")
	flags.StringVar(&opts.outFile, "out", "", "client result JSON")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if opts.endpoint == "" || opts.caFile == "" || opts.clientCert == "" || opts.clientKey == "" {
		return errors.New("client: --endpoint, --ca, --client-cert and --client-key are required")
	}
	if opts.envelopesFile == "" || opts.outFile == "" {
		return errors.New("client: --envelopes and --out are required")
	}
	if opts.connections < 0 || opts.messagesPerConn < 0 || opts.warmup < 0 {
		return errors.New("client: connections, messages-per-connection and warmup must be >= 0")
	}
	if opts.connectConcurrency < 1 {
		opts.connectConcurrency = 1
	}
	envelopes, err := readEnvelopePool(opts.envelopesFile)
	if err != nil {
		return err
	}
	required := opts.warmup + opts.connections*opts.messagesPerConn
	if len(envelopes) < required {
		return fmt.Errorf("client: %d envelopes on disk, %d required", len(envelopes), required)
	}

	connectFn := func() (*transport.Client, error) {
		return transport.ConnectClientOpts(transport.ClientOptions{
			Endpoint:    opts.endpoint,
			Timeout:     opts.timeout,
			CAFile:      opts.caFile,
			TLSCertFile: opts.clientCert,
			TLSKeyFile:  opts.clientKey,
		})
	}

	if opts.warmup > 0 {
		client, err := connectFn()
		if err != nil {
			return fmt.Errorf("client: warmup connect: %w", err)
		}
		for i := 0; i < opts.warmup; i++ {
			if err := sendAccepted(client, envelopes[i]); err != nil {
				client.Close()
				return fmt.Errorf("client: warmup %d: %w", i, err)
			}
		}
		client.Close()
	}

	output := benchClientOutput{OK: true, ConnectMS: make([]float64, opts.connections)}
	connectMS := make([][]float64, opts.connections)
	ackMS := make([][]float64, opts.connections)
	for i := range connectMS {
		connectMS[i] = nil
	}
	var mu sync.Mutex
	var firstErr error
	recordErr := func(err error) {
		if err == nil {
			return
		}
		mu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		mu.Unlock()
	}

	start := make(chan struct{})
	var ready sync.WaitGroup
	ready.Add(opts.connections)
	var done sync.WaitGroup
	done.Add(opts.connections)
	handshakes := make(chan struct{}, opts.connectConcurrency)
	if opts.connections > 0 {
		for i := 0; i < opts.connections; i++ {
			go func(index int) {
				defer done.Done()
				handshakes <- struct{}{}
				begin := time.Now()
				client, err := connectFn()
				connectMS[index] = []float64{round3(float64(time.Since(begin).Microseconds()) / 1000)}
				<-handshakes
				if err != nil {
					recordErr(fmt.Errorf("connection %d connect: %w", index, err))
					ready.Done()
					return
				}
				defer client.Close()
				ready.Done()
				<-start
				offset := opts.warmup + index*opts.messagesPerConn
				latencies := make([]float64, 0, opts.messagesPerConn)
				for j := 0; j < opts.messagesPerConn; j++ {
					sendBegin := time.Now()
					err := sendAccepted(client, envelopes[offset+j])
					latencies = append(latencies, round3(float64(time.Since(sendBegin).Microseconds())/1000))
					if err != nil {
						recordErr(fmt.Errorf("connection %d message %d: %w", index, j, err))
						return
					}
				}
				ackMS[index] = latencies
			}(i)
		}
		ready.Wait()
	}
	loadStart := time.Now()
	close(start)
	done.Wait()
	loadEnd := time.Now()

	if firstErr != nil {
		return firstErr
	}
	for i := range output.ConnectMS {
		if len(connectMS[i]) == 1 {
			output.ConnectMS[i] = connectMS[i][0]
		}
	}
	for i := range ackMS {
		output.AckMS = append(output.AckMS, ackMS[i]...)
	}
	sort.Float64s(output.AckMS)
	output.Messages = len(output.AckMS)
	output.LoadElapsedMS = round3(float64(loadEnd.Sub(loadStart).Microseconds()) / 1000)
	raw, err := json.MarshalIndent(output, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(opts.outFile, raw, 0o600); err != nil {
		return err
	}
	fmt.Printf("MF_BENCH_CLIENT_OK %s messages=%d elapsed_ms=%.3f\n", opts.endpoint, output.Messages, output.LoadElapsedMS)
	return nil
}

func sendAccepted(client *transport.Client, envelope []byte) error {
	ack, err := client.SendEnvelope(json.RawMessage(envelope))
	if err != nil {
		return err
	}
	payload, ok := ack["payload"].(map[string]any)
	if !ok {
		return fmt.Errorf("ack has no payload: %v", ack)
	}
	if state, _ := payload["state"].(string); state != "accepted" {
		return fmt.Errorf("ack state %q: %v", state, ack)
	}
	return nil
}

func readEnvelopePool(path string) ([][]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	reader := bufio.NewReaderSize(file, 256*1024)
	var envelopes [][]byte
	for {
		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			trimmed := strings.TrimSpace(line)
			if trimmed != "" {
				if !json.Valid([]byte(trimmed)) {
					return nil, fmt.Errorf("%s: envelope %d is not valid JSON", path, len(envelopes)+1)
				}
				envelopes = append(envelopes, []byte(trimmed))
			}
		}
		if err != nil {
			break
		}
	}
	return envelopes, nil
}

func round3(value float64) float64 {
	return math.Round(value*1000) / 1000
}

// percentile uses the same nearest-rank definition as the existing transport
// matrix harness: sorted[ceil(q*n)-1].
func percentile(sorted []float64, q float64) float64 {
	if len(sorted) == 0 {
		return math.NaN()
	}
	index := int(math.Ceil(q*float64(len(sorted)))) - 1
	if index < 0 {
		index = 0
	}
	if index >= len(sorted) {
		index = len(sorted) - 1
	}
	return sorted[index]
}

func median(values []float64) float64 {
	filtered := make([]float64, 0, len(values))
	for _, value := range values {
		if !math.IsNaN(value) {
			filtered = append(filtered, value)
		}
	}
	if len(filtered) == 0 {
		return math.NaN()
	}
	sort.Float64s(filtered)
	mid := len(filtered) / 2
	if len(filtered)%2 == 1 {
		return filtered[mid]
	}
	return (filtered[mid-1] + filtered[mid]) / 2
}
