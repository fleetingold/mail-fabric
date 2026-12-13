package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

const (
	benchSchema    = "mf-quic-bench.v0"
	benchProtocol  = "mf/0"
	benchWarmup    = 20
	benchReadyWait = 30 * time.Second
)

type matrixConfig struct {
	goServer           string
	goClient           string
	rustServer         string
	rustClient         string
	outFile            string
	evidence           string
	stateRoot          string
	samples            int
	warmup             int
	connectConcurrency int
	rowSettle          time.Duration
	sampleSettle       time.Duration
	startupSettle      time.Duration
	filter             string
}

type pairSpec struct {
	key    string
	client string
	server string
}

type sizeSpec struct {
	key      string
	bytes    int
	perConn  map[int]int
	bodyNote string
}

var benchPairs = []pairSpec{
	{key: "go-go", client: "go", server: "go"},
	{key: "go-rust", client: "go", server: "rust"},
	{key: "rust-go", client: "rust", server: "go"},
	{key: "rust-rust", client: "rust", server: "rust"},
}

var benchSizes = []sizeSpec{
	{key: "1kb", bytes: 1024, perConn: map[int]int{1: 200, 100: 10}, bodyNote: "1 KiB body"},
	{key: "64kb", bytes: 65536, perConn: map[int]int{1: 100, 100: 5}, bodyNote: "64 KiB body"},
}

var benchConnections = []int{1, 100}

type readyInfo struct {
	Endpoint string         `json:"endpoint"`
	PID      int            `json:"pid"`
	Impl     string         `json:"impl"`
	Binding  string         `json:"binding"`
	TLS      map[string]any `json:"tls"`
}

type rssFacts struct {
	PID               int    `json:"pid"`
	RSSBaselineBytes  uint64 `json:"rss_baseline_bytes"`
	RSSAfterBytes     uint64 `json:"rss_after_bytes"`
	RSSPeakBytes      uint64 `json:"rss_peak_bytes"`
	RSSBaselineSource string `json:"rss_baseline_source,omitempty"`
}

type clientFacts struct {
	PID          int    `json:"pid"`
	RSSLastBytes uint64 `json:"rss_last_bytes"`
	RSSPeakBytes uint64 `json:"rss_peak_bytes"`
}

type journalFacts struct {
	Expected int   `json:"expected"`
	Counted  int   `json:"counted"`
	Bytes    int64 `json:"bytes"`
}

type sampleRow struct {
	Pair                  string       `json:"pair"`
	ClientImpl            string       `json:"client_impl"`
	ServerImpl            string       `json:"server_impl"`
	Size                  string       `json:"size"`
	SizeBytes             int          `json:"size_bytes"`
	Connections           int          `json:"connections"`
	MessagesPerConnection int          `json:"messages_per_connection"`
	Sample                int          `json:"sample"`
	Status                string       `json:"status"`
	Error                 string       `json:"error,omitempty"`
	Endpoint              string       `json:"endpoint,omitempty"`
	ConnectP50MS          float64      `json:"connect_p50_ms"`
	ConnectP95MS          float64      `json:"connect_p95_ms"`
	AckP50MS              float64      `json:"ack_p50_ms"`
	AckP95MS              float64      `json:"ack_p95_ms"`
	AckP99MS              float64      `json:"ack_p99_ms"`
	ThroughputMsgS        float64      `json:"throughput_msg_s"`
	BodyMBps              float64      `json:"body_mbps"`
	Messages              int          `json:"messages"`
	LoadElapsedMS         float64      `json:"load_elapsed_ms"`
	Server                rssFacts     `json:"server"`
	Client                clientFacts  `json:"client"`
	Journal               journalFacts `json:"journal"`
}

type summaryRow struct {
	Pair                  string  `json:"pair"`
	ClientImpl            string  `json:"client_impl"`
	ServerImpl            string  `json:"server_impl"`
	Size                  string  `json:"size"`
	SizeBytes             int     `json:"size_bytes"`
	Connections           int     `json:"connections"`
	MessagesPerConnection int     `json:"messages_per_connection"`
	Samples               int     `json:"samples"`
	ConnectP50MS          float64 `json:"connect_p50_ms"`
	ConnectP95MS          float64 `json:"connect_p95_ms"`
	AckP50MS              float64 `json:"ack_p50_ms"`
	AckP95MS              float64 `json:"ack_p95_ms"`
	AckP99MS              float64 `json:"ack_p99_ms"`
	ThroughputMsgS        float64 `json:"throughput_msg_s"`
	BodyMBps              float64 `json:"body_mbps"`
	ServerRSSAfterMiB     float64 `json:"server_rss_after_mib"`
	ServerRSSPeakMiB      float64 `json:"server_rss_peak_mib"`
	ServerRSSBaselineMiB  float64 `json:"server_rss_baseline_mib"`
	ClientRSSPeakMiB      float64 `json:"client_rss_peak_mib"`
	JournalRecords        int     `json:"journal_records"`
	JournalMiB            float64 `json:"journal_mib"`
}

type matrixResult struct {
	Schema         string           `json:"schema"`
	CapturedAt     string           `json:"captured_at"`
	CapturedAtUTC  string           `json:"captured_at_utc"`
	Protocol       string           `json:"protocol"`
	MTLS           bool             `json:"mtls"`
	Warmup         int              `json:"warmup_messages"`
	ProcessSamples int              `json:"process_samples"`
	Environment    map[string]any   `json:"environment"`
	Binaries       map[string]any   `json:"binaries"`
	Rows           []sampleRow      `json:"rows"`
	Summary        []summaryRow     `json:"summary"`
	NotRun         []map[string]any `json:"not_run"`
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "client":
		err = runBenchClient(os.Args[2:])
	case "matrix":
		err = runMatrix(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "mf-quic-bench: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `mf-quic-bench (Windows QUIC bench slice)
  client --endpoint <quic://host:port> --ca <pem> --client-cert <pem> --client-key <pem>
         --envelopes <jsonl> --connections <n> --messages-per-connection <n>
         [--warmup <n>] [--out <json>]
  matrix --go-server <exe> --go-client <exe> --rust-server <exe> --rust-client <exe>
         --evidence <dir> --out <json> [--samples 2] [--warmup 20] [--filter <substring>]`)
}

func runMatrix(args []string) error {
	flags := flag.NewFlagSet("matrix", flag.ContinueOnError)
	var cfg matrixConfig
	flags.StringVar(&cfg.goServer, "go-server", "", "Go mf-broker server binary")
	flags.StringVar(&cfg.goClient, "go-client", "", "Go bench client binary (default: this executable)")
	flags.StringVar(&cfg.rustServer, "rust-server", "", "Rust mf-broker server binary (QUIC feature)")
	flags.StringVar(&cfg.rustClient, "rust-client", "", "Rust bench client binary (QUIC feature)")
	flags.StringVar(&cfg.outFile, "out", "", "raw matrix JSON")
	flags.StringVar(&cfg.evidence, "evidence", "", "evidence root (world, pools, logs)")
	flags.StringVar(&cfg.stateRoot, "state-root", "", "transient journal state root (default: temp dir)")
	flags.IntVar(&cfg.samples, "samples", 2, "process samples per row")
	flags.IntVar(&cfg.warmup, "warmup", benchWarmup, "warmup messages sent on one extra connection")
	flags.IntVar(&cfg.connectConcurrency, "connect-concurrency", 16, "maximum simultaneous QUIC handshakes")
	flags.DurationVar(&cfg.rowSettle, "row-settle", time.Second, "pause between rows")
	flags.DurationVar(&cfg.sampleSettle, "sample-settle", 5*time.Second, "pause between process samples")
	flags.DurationVar(&cfg.startupSettle, "startup-settle", 10*time.Second, "pause after fixture generation before the first row")
	flags.StringVar(&cfg.filter, "filter", "", "only run labels containing this substring")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if cfg.goServer == "" || cfg.rustServer == "" || cfg.rustClient == "" {
		return errors.New("matrix: --go-server, --rust-server and --rust-client are required")
	}
	if cfg.outFile == "" || cfg.evidence == "" {
		return errors.New("matrix: --out and --evidence are required")
	}
	if cfg.samples < 1 {
		return errors.New("matrix: --samples must be >= 1")
	}
	if cfg.connectConcurrency < 1 {
		return errors.New("matrix: --connect-concurrency must be >= 1")
	}
	if cfg.stateRoot == "" {
		cfg.stateRoot = filepath.Join(os.TempDir(), "mf-quic-bench-state")
	}
	if err := os.RemoveAll(cfg.stateRoot); err != nil {
		return err
	}
	if cfg.goClient == "" {
		executable, err := os.Executable()
		if err != nil {
			return err
		}
		cfg.goClient = executable
	}
	for _, path := range []string{cfg.goServer, cfg.goClient, cfg.rustServer, cfg.rustClient} {
		if info, err := os.Stat(path); err != nil || info.IsDir() {
			return fmt.Errorf("matrix: binary %s is not a file", path)
		}
	}
	if err := os.MkdirAll(cfg.evidence, 0o700); err != nil {
		return err
	}
	dirs := map[string]string{
		"world":  filepath.Join(cfg.evidence, "world"),
		"pools":  filepath.Join(cfg.evidence, "pools"),
		"logs":   filepath.Join(cfg.evidence, "logs"),
		"client": filepath.Join(cfg.evidence, "client"),
		"state":  cfg.stateRoot,
	}
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}

	rows := selectedRows(cfg.filter, 1)
	if len(rows) == 0 {
		return fmt.Errorf("matrix: filter %q selected no rows", cfg.filter)
	}
	fmt.Printf("mf-quic-bench: %d row(s), %d process sample(s), warmup %d\n", len(rows), cfg.samples, cfg.warmup)

	world, err := generateBenchWorld(dirs["world"])
	if err != nil {
		return fmt.Errorf("fixtures: %w", err)
	}

	type poolKey struct {
		size  string
		conns int
	}

	binaries := map[string]any{}
	for name, path := range map[string]string{
		"go_server": cfg.goServer, "go_client": cfg.goClient,
		"rust_server": cfg.rustServer, "rust_client": cfg.rustClient,
	} {
		hash, err := sha256File(path)
		if err != nil {
			return err
		}
		binaries[name] = map[string]any{"path": path, "sha256": hash}
	}

	result := matrixResult{
		Schema:         benchSchema,
		CapturedAt:     time.Now().Format(time.RFC3339),
		CapturedAtUTC:  time.Now().UTC().Format(time.RFC3339),
		Protocol:       benchProtocol,
		MTLS:           true,
		Warmup:         cfg.warmup,
		ProcessSamples: cfg.samples,
		Environment: map[string]any{
			"os":                   runtime.GOOS,
			"arch":                 runtime.GOARCH,
			"go_version":           runtime.Version(),
			"logical_cpus":         runtime.NumCPU(),
			"processor_identifier": os.Getenv("PROCESSOR_IDENTIFIER"),
			"hostname":             hostname(),
			"state_root":           cfg.stateRoot,
			"connect_concurrency":  cfg.connectConcurrency,
			"row_settle_ms":        cfg.rowSettle.Milliseconds(),
			"sample_settle_ms":     cfg.sampleSettle.Milliseconds(),
			"startup_settle_ms":    cfg.startupSettle.Milliseconds(),
			"note":                 "single Windows host, loopback QUIC only; no Linux or multi-host claim",
		},
		Binaries: binaries,
		NotRun: []map[string]any{
			{
				"connections": 1000,
				"status":      "NOT_RUN",
				"reason":      "Windows cap / M3.2 Windows slice measures 1 and 100 connections only; no 1000-connection number or cap is derived",
			},
		},
	}

	failed := 0
	for sample := 1; sample <= cfg.samples; sample++ {
		sampleRows := selectedRows(cfg.filter, sample)
		samplePools := map[poolKey]string{}
		for _, plan := range sampleRows {
			key := poolKey{size: plan.size.key, conns: plan.conns}
			if _, ok := samplePools[key]; ok {
				continue
			}
			count := cfg.warmup + plan.conns*plan.messages
			path := filepath.Join(dirs["pools"], fmt.Sprintf("s%d-%s-%d.jsonl", sample, plan.size.key, plan.conns))
			fmt.Printf("fixtures: sample %d envelope pool %s (%d envelopes, body %d)\n", sample, path, count, plan.size.bytes)
			if err := writeEnvelopePool(path, world.identity, plan.size.bytes, count); err != nil {
				return fmt.Errorf("envelope pool: %w", err)
			}
			samplePools[key] = path
		}
		if cfg.startupSettle > 0 {
			fmt.Printf("settle: %.1fs after fixture generation for sample %d\n", cfg.startupSettle.Seconds(), sample)
			time.Sleep(cfg.startupSettle)
		}
		for _, plan := range sampleRows {
			label := fmt.Sprintf("%s/%s/%d", plan.pair.key, plan.size.key, plan.conns)
			row, err := runRow(cfg, dirs, world, plan, sample, samplePools[poolKey{size: plan.size.key, conns: plan.conns}])
			result.Rows = append(result.Rows, row)
			if err != nil {
				failed++
				fmt.Printf("FAIL %s sample %d: %v\n", label, sample, err)
			} else {
				fmt.Printf("OK   %s sample %d: %.1f msg/s, ack p50 %.3f ms, server peak %.1f MiB\n",
					label, sample, row.ThroughputMsgS, row.AckP50MS, float64(row.Server.RSSPeakBytes)/1024/1024)
			}
			if cfg.rowSettle > 0 {
				time.Sleep(cfg.rowSettle)
			}
		}
		if sample < cfg.samples && cfg.sampleSettle > 0 {
			time.Sleep(cfg.sampleSettle)
		}
	}

	result.Summary = summarize(result.Rows)
	if err := writeMatrixJSON(cfg.outFile, result); err != nil {
		return err
	}
	reportPath := strings.TrimSuffix(cfg.outFile, filepath.Ext(cfg.outFile)) + ".md"
	if err := writeMatrixMarkdown(reportPath, result); err != nil {
		return err
	}
	fmt.Printf("matrix: raw JSON %s\nmatrix: table %s\n", cfg.outFile, reportPath)
	if failed > 0 {
		return fmt.Errorf("%d row(s) failed; inspect %s", failed, dirs["logs"])
	}
	// Journal state directories are intentionally kept for the whole run: deleting
	// a multi-megabyte journal between rows perturbs the next row's fsync tail.
	_ = os.RemoveAll(cfg.stateRoot)
	return nil
}

type rowPlan struct {
	pair     pairSpec
	size     sizeSpec
	conns    int
	messages int
}

func selectedRows(filter string, sample int) []rowPlan {
	shift := 0
	if len(benchPairs) > 0 {
		shift = (sample - 1) % len(benchPairs)
	}
	order := append(append([]pairSpec{}, benchPairs[shift:]...), benchPairs[:shift]...)
	var rows []rowPlan
	for _, size := range benchSizes {
		for _, conns := range benchConnections {
			for _, pair := range order {
				messages, ok := size.perConn[conns]
				if !ok {
					continue
				}
				label := fmt.Sprintf("%s/%s/%d", pair.key, size.key, conns)
				if filter != "" && !strings.Contains(label, filter) {
					continue
				}
				rows = append(rows, rowPlan{pair: pair, size: size, conns: conns, messages: messages})
			}
		}
	}
	return rows
}

func serverBinary(cfg matrixConfig, impl string) string {
	if impl == "go" {
		return cfg.goServer
	}
	return cfg.rustServer
}

func clientBinary(cfg matrixConfig, impl string) string {
	if impl == "go" {
		return cfg.goClient
	}
	return cfg.rustClient
}

func runRow(cfg matrixConfig, dirs map[string]string, world *benchWorld, plan rowPlan, sample int, poolPath string) (sampleRow, error) {
	label := fmt.Sprintf("%s-%s-%d-s%d", plan.pair.key, plan.size.key, plan.conns, sample)
	row := sampleRow{
		Pair:                  plan.pair.key,
		ClientImpl:            plan.pair.client,
		ServerImpl:            plan.pair.server,
		Size:                  plan.size.key,
		SizeBytes:             plan.size.bytes,
		Connections:           plan.conns,
		MessagesPerConnection: plan.messages,
		Sample:                sample,
		Status:                "error",
	}
	stateDir := filepath.Join(dirs["state"], label)
	if err := os.RemoveAll(stateDir); err != nil {
		return row, err
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return row, err
	}
	serverLogPath := filepath.Join(dirs["logs"], label+"-server.log")
	clientLogPath := filepath.Join(dirs["logs"], label+"-client.log")
	clientOutPath := filepath.Join(dirs["client"], label+".json")

	serverLog, err := os.Create(serverLogPath)
	if err != nil {
		return row, err
	}
	defer serverLog.Close()
	serverCmd := exec.Command(serverBinary(cfg, plan.pair.server),
		"transport-serve",
		"--listen", "quic://127.0.0.1:0",
		"--trust", world.trustFile,
		"--state-dir", stateDir,
		"--realm", benchPeerRealm,
		"--tls-cert", world.serverCert,
		"--tls-key", world.serverKey,
		"--tls-client-ca", world.clientCA,
	)
	stdout, err := serverCmd.StdoutPipe()
	if err != nil {
		return row, err
	}
	serverCmd.Stderr = serverLog
	if err := serverCmd.Start(); err != nil {
		return row, err
	}
	ready, err := waitForReady(stdout, benchReadyWait)
	if err != nil {
		_ = serverCmd.Process.Kill()
		_ = serverCmd.Wait()
		row.Error = fmt.Sprintf("server ready: %v; log %s", err, serverLogPath)
		return row, errors.New(row.Error)
	}
	go io.Copy(io.Discard, stdout)
	row.Endpoint = ready.Endpoint
	serverPID := serverCmd.Process.Pid
	row.Server.PID = serverPID
	row.Server.RSSBaselineSource = "working_set_after_ready"

	baseline, _, baselineErr := processMemory(serverPID)
	if baselineErr == nil {
		row.Server.RSSBaselineBytes = baseline
	}
	serverSampler := startRSSSampler(serverPID)

	clientLog, err := os.Create(clientLogPath)
	if err != nil {
		_ = serverCmd.Process.Kill()
		_ = serverCmd.Wait()
		return row, err
	}
	defer clientLog.Close()
	clientArgs := []string{
		"--endpoint", ready.Endpoint,
		"--ca", world.caFile(),
		"--client-cert", world.clientCert,
		"--client-key", world.clientKey,
		"--envelopes", poolPath,
		"--connections", fmt.Sprint(plan.conns),
		"--messages-per-connection", fmt.Sprint(plan.messages),
		"--warmup", fmt.Sprint(cfg.warmup),
		"--connect-concurrency", fmt.Sprint(cfg.connectConcurrency),
		"--out", clientOutPath,
	}
	var clientCmd *exec.Cmd
	if plan.pair.client == "go" {
		clientCmd = exec.Command(cfg.goClient, append([]string{"client"}, clientArgs...)...)
	} else {
		clientCmd = exec.Command(cfg.rustClient, clientArgs...)
	}
	clientCmd.Stdout = clientLog
	clientCmd.Stderr = clientLog
	if err := clientCmd.Start(); err != nil {
		stopRSSSampler(serverSampler)
		_ = serverCmd.Process.Kill()
		_ = serverCmd.Wait()
		return row, err
	}
	clientPID := clientCmd.Process.Pid
	row.Client.PID = clientPID
	clientSampler := startRSSSampler(clientPID)
	clientErr := clientCmd.Wait()
	clientPeak, clientLast := stopRSSSampler(clientSampler)
	row.Client.RSSPeakBytes = clientPeak
	row.Client.RSSLastBytes = clientLast
	serverPeak, serverLast := stopRSSSampler(serverSampler)
	row.Server.RSSPeakBytes = serverPeak
	row.Server.RSSAfterBytes = serverLast

	after, _, afterErr := processMemory(serverPID)
	if afterErr == nil {
		row.Server.RSSAfterBytes = after
		if after > row.Server.RSSPeakBytes {
			row.Server.RSSPeakBytes = after
		}
	}

	count, bytes, journalErr := countJournal(stateDir)
	row.Journal = journalFacts{Expected: cfg.warmup + plan.conns*plan.messages, Counted: count, Bytes: bytes}
	_ = serverCmd.Process.Kill()
	_ = serverCmd.Wait()

	if clientErr != nil {
		row.Error = fmt.Sprintf("client exit: %v; %s", clientErr, tailFile(clientLogPath, 4096))
		return row, errors.New(row.Error)
	}
	if journalErr != nil {
		row.Error = fmt.Sprintf("journal count: %v", journalErr)
		return row, errors.New(row.Error)
	}
	if count != row.Journal.Expected {
		row.Error = fmt.Sprintf("journal records %d != expected %d", count, row.Journal.Expected)
		return row, errors.New(row.Error)
	}
	clientOutput, err := readClientOutput(clientOutPath)
	if err != nil {
		row.Error = fmt.Sprintf("client output: %v", err)
		return row, errors.New(row.Error)
	}
	if len(clientOutput.AckMS) != plan.conns*plan.messages {
		row.Error = fmt.Sprintf("client ack latencies %d != %d", len(clientOutput.AckMS), plan.conns*plan.messages)
		return row, errors.New(row.Error)
	}
	row.Messages = clientOutput.Messages
	row.LoadElapsedMS = clientOutput.LoadElapsedMS
	sortedConnect := append([]float64(nil), clientOutput.ConnectMS...)
	sort.Float64s(sortedConnect)
	row.ConnectP50MS = round3(percentile(sortedConnect, 0.5))
	row.ConnectP95MS = round3(percentile(sortedConnect, 0.95))
	row.AckP50MS = round3(percentile(clientOutput.AckMS, 0.5))
	row.AckP95MS = round3(percentile(clientOutput.AckMS, 0.95))
	row.AckP99MS = round3(percentile(clientOutput.AckMS, 0.99))
	if clientOutput.LoadElapsedMS > 0 {
		row.ThroughputMsgS = round3(float64(clientOutput.Messages) / (clientOutput.LoadElapsedMS / 1000))
		row.BodyMBps = round3(row.ThroughputMsgS * float64(plan.size.bytes) / 1_000_000)
	}
	row.Status = "ok"
	return row, nil
}

func waitForReady(stdout io.ReadCloser, timeout time.Duration) (readyInfo, error) {
	type result struct {
		info readyInfo
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		scanner := bufio.NewScanner(stdout)
		scanner.Buffer(make([]byte, 64*1024), 1024*1024)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if !strings.HasPrefix(line, "MF_TRANSPORT_READY ") {
				continue
			}
			payload := strings.TrimPrefix(line, "MF_TRANSPORT_READY ")
			var info readyInfo
			if err := json.Unmarshal([]byte(payload), &info); err != nil {
				ch <- result{err: fmt.Errorf("ready line is not JSON: %w", err)}
				return
			}
			ch <- result{info: info}
			return
		}
		ch <- result{err: errors.New("server closed stdout before MF_TRANSPORT_READY")}
	}()
	select {
	case res := <-ch:
		if res.err != nil {
			return readyInfo{}, res.err
		}
		if res.info.Endpoint == "" {
			return readyInfo{}, errors.New("ready line has no endpoint")
		}
		return res.info, nil
	case <-time.After(timeout):
		return readyInfo{}, fmt.Errorf("timed out after %s waiting for MF_TRANSPORT_READY", timeout)
	}
}

type benchClientOutputFile struct {
	OK            bool      `json:"ok"`
	ConnectMS     []float64 `json:"connect_ms"`
	AckMS         []float64 `json:"ack_ms"`
	LoadElapsedMS float64   `json:"load_elapsed_ms"`
	Messages      int       `json:"messages"`
}

func readClientOutput(path string) (benchClientOutputFile, error) {
	var output benchClientOutputFile
	raw, err := os.ReadFile(path)
	if err != nil {
		return output, err
	}
	if err := json.Unmarshal(raw, &output); err != nil {
		return output, err
	}
	if !output.OK {
		return output, errors.New("client reported ok=false")
	}
	return output, nil
}

func countJournal(stateDir string) (int, int64, error) {
	entries, err := os.ReadDir(stateDir)
	if err != nil {
		return 0, 0, err
	}
	totalLines := 0
	var totalBytes int64
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "transport-journal") || !strings.HasSuffix(name, ".jsonl") {
			continue
		}
		path := filepath.Join(stateDir, name)
		info, err := entry.Info()
		if err != nil {
			return 0, 0, err
		}
		totalBytes += info.Size()
		file, err := os.Open(path)
		if err != nil {
			return 0, 0, err
		}
		reader := bufio.NewReaderSize(file, 256*1024)
		for {
			_, readErr := reader.ReadString('\n')
			if readErr != nil {
				break
			}
			totalLines++
		}
		file.Close()
	}
	return totalLines, totalBytes, nil
}

func summarize(rows []sampleRow) []summaryRow {
	type key struct {
		pair  string
		size  string
		conns int
	}
	order := []key{}
	groups := map[key][]sampleRow{}
	for _, row := range rows {
		if row.Status != "ok" {
			continue
		}
		k := key{pair: row.Pair, size: row.Size, conns: row.Connections}
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], row)
	}
	summary := make([]summaryRow, 0, len(order))
	for _, k := range order {
		group := groups[k]
		first := group[0]
		collect := func(value func(sampleRow) float64) []float64 {
			values := make([]float64, 0, len(group))
			for _, row := range group {
				values = append(values, value(row))
			}
			return values
		}
		summary = append(summary, summaryRow{
			Pair:                  first.Pair,
			ClientImpl:            first.ClientImpl,
			ServerImpl:            first.ServerImpl,
			Size:                  first.Size,
			SizeBytes:             first.SizeBytes,
			Connections:           first.Connections,
			MessagesPerConnection: first.MessagesPerConnection,
			Samples:               len(group),
			ConnectP50MS:          round3(median(collect(func(r sampleRow) float64 { return r.ConnectP50MS }))),
			ConnectP95MS:          round3(median(collect(func(r sampleRow) float64 { return r.ConnectP95MS }))),
			AckP50MS:              round3(median(collect(func(r sampleRow) float64 { return r.AckP50MS }))),
			AckP95MS:              round3(median(collect(func(r sampleRow) float64 { return r.AckP95MS }))),
			AckP99MS:              round3(median(collect(func(r sampleRow) float64 { return r.AckP99MS }))),
			ThroughputMsgS:        round3(median(collect(func(r sampleRow) float64 { return r.ThroughputMsgS }))),
			BodyMBps:              round3(median(collect(func(r sampleRow) float64 { return r.BodyMBps }))),
			ServerRSSAfterMiB:     round3(median(collect(func(r sampleRow) float64 { return float64(r.Server.RSSAfterBytes) / 1024 / 1024 }))),
			ServerRSSPeakMiB:      round3(median(collect(func(r sampleRow) float64 { return float64(r.Server.RSSPeakBytes) / 1024 / 1024 }))),
			ServerRSSBaselineMiB:  round3(median(collect(func(r sampleRow) float64 { return float64(r.Server.RSSBaselineBytes) / 1024 / 1024 }))),
			ClientRSSPeakMiB:      round3(median(collect(func(r sampleRow) float64 { return float64(r.Client.RSSPeakBytes) / 1024 / 1024 }))),
			JournalRecords:        first.Journal.Counted,
			JournalMiB:            round3(median(collect(func(r sampleRow) float64 { return float64(r.Journal.Bytes) / 1024 / 1024 }))),
		})
	}
	return summary
}

func writeMatrixJSON(path string, result matrixResult) error {
	raw, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o600)
}

func writeMatrixMarkdown(path string, result matrixResult) error {
	var builder strings.Builder
	builder.WriteString("# QUIC bench matrix (raw run)\n\n")
	builder.WriteString(fmt.Sprintf("- captured_at: %s (%s)\n", result.CapturedAt, result.CapturedAtUTC))
	builder.WriteString(fmt.Sprintf("- protocol: %s, mTLS: %v, warmup: %d, samples: %d\n", result.Protocol, result.MTLS, result.Warmup, result.ProcessSamples))
	builder.WriteString(fmt.Sprintf("- environment: %v\n", result.Environment))
	builder.WriteString(fmt.Sprintf("- binaries: %v\n\n", result.Binaries))
	builder.WriteString("| Pair | Client | Server | Size | Conns | Msgs/conn | Connect p50 | Ack p50 | Ack p95 | Ack p99 | msg/s | MB/s | Server RSS after (MiB) | Server RSS peak (MiB) | Client RSS peak (MiB) | Journal |\n")
	builder.WriteString("|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
	for _, row := range result.Summary {
		builder.WriteString(fmt.Sprintf("| %s | %s | %s | %s | %d | %d | %.3f | %.3f | %.3f | %.3f | %.1f | %.3f | %.1f | %.1f | %.1f | %d / %.1f MiB |\n",
			row.Pair, row.ClientImpl, row.ServerImpl, row.Size, row.Connections, row.MessagesPerConnection,
			row.ConnectP50MS, row.AckP50MS, row.AckP95MS, row.AckP99MS, row.ThroughputMsgS, row.BodyMBps,
			row.ServerRSSAfterMiB, row.ServerRSSPeakMiB, row.ClientRSSPeakMiB, row.JournalRecords, row.JournalMiB))
	}
	builder.WriteString("\n")
	for _, item := range result.NotRun {
		builder.WriteString(fmt.Sprintf("- %v: %v\n", item["connections"], item["reason"]))
	}
	return os.WriteFile(path, []byte(builder.String()), 0o600)
}

func sha256File(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func tailFile(path string, limit int64) string {
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return ""
	}
	offset := info.Size() - limit
	if offset < 0 {
		offset = 0
	}
	if _, err := file.Seek(offset, io.SeekStart); err != nil {
		return ""
	}
	raw, err := io.ReadAll(file)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func hostname() string {
	name, err := os.Hostname()
	if err != nil {
		return ""
	}
	return name
}
