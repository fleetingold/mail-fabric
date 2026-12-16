// M2.4 cross-host volume probe helpers for the Go implementation.
//
// The parent runs an explicit peer command on the second host. The command is
// appended with <peerDir> <token> and must run either the Go binary in hidden
// __probe-peer mode or the standalone Node grant-quota-probe-peer.mjs worker.
// The worker checks the shared volume from the second host, observes the
// parent's value, publishes its own value, takes over a stale lock, and reports
// its host identity plus wall/monotonic clock readings.

package grantquota

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

const (
	ProbePeerRequestFormat = "mf-grant-quota-probe-peer-request/1"
	ProbePeerResultFormat  = "mf-grant-quota-probe-peer-result/1"
	ProbePeerArg           = "__probe-peer"
	probePeerTimeout       = 20 * time.Second
	probePeerStaleBackdate = 10 * time.Second
	crossHostClockTolMS    = int64(5000)
	peerWallMonoTolMS      = int64(10_000)
)

// ProbeOptions configures RunVolumeProbeWithOptions.
type ProbeOptions struct {
	Scope   string
	Peer    string
	PeerDir string
	PeerCmd []string
}

type probePeerRequest struct {
	Format        string `json:"format"`
	Token         string `json:"token"`
	ExpectedValue string `json:"expected_value"`
	Reads         int    `json:"reads"`
	StaleMS       int64  `json:"stale_ms"`
	CreatedAt     string `json:"created_at"`
}

type probePeerCapability struct {
	OK     bool   `json:"ok"`
	Status string `json:"status,omitempty"`
	Detail any    `json:"detail"`
}

type probePeerCapabilities struct {
	StoreDir        probePeerCapability `json:"store_dir"`
	ExclusiveCreate probePeerCapability `json:"exclusive_create"`
	AtomicReplace   probePeerCapability `json:"atomic_replace"`
	FileFsync       probePeerCapability `json:"file_fsync"`
	DirFsync        probePeerCapability `json:"dir_fsync"`
	ExclusiveLock   probePeerCapability `json:"exclusive_lock"`
	StaleTakeover   probePeerCapability `json:"stale_takeover"`
}

type probePeerMonotonic struct {
	OK      bool    `json:"ok"`
	DeltaMS float64 `json:"delta_ms"`
}

type probePeerWallMonotonic struct {
	OK               bool  `json:"ok"`
	WallDeltaMS      int64 `json:"wall_delta_ms"`
	MonotonicDeltaMS int64 `json:"monotonic_delta_ms"`
	SkewMS           int64 `json:"skew_ms"`
	ToleranceMS      int64 `json:"tolerance_ms"`
}

type probePeerVisibility struct {
	OK           bool `json:"ok"`
	Reads        int  `json:"reads"`
	Mismatches   int  `json:"mismatches"`
	PartialReads int  `json:"partial_reads"`
}

type probePeerChildValue struct {
	Token  string `json:"token"`
	PID    int    `json:"pid"`
	Host   string `json:"host"`
	WallMS int64  `json:"wall_ms"`
	MonoMS int64  `json:"mono_ms"`
}

type probePeerResult struct {
	Format         string                 `json:"format"`
	OK             bool                   `json:"ok"`
	Error          string                 `json:"error,omitempty"`
	Token          string                 `json:"token"`
	Host           string                 `json:"host"`
	Platform       string                 `json:"platform"`
	Impl           string                 `json:"impl"`
	PID            int                    `json:"pid"`
	StartedWallMS  int64                  `json:"started_wall_ms"`
	StartedMonoMS  float64                `json:"started_mono_ms"`
	FinishedWallMS int64                  `json:"finished_wall_ms"`
	FinishedMonoMS float64                `json:"finished_mono_ms"`
	Monotonic      probePeerMonotonic     `json:"monotonic"`
	WallMonotonic  probePeerWallMonotonic `json:"wall_monotonic"`
	Capabilities   probePeerCapabilities  `json:"capabilities"`
	Visibility     probePeerVisibility    `json:"visibility"`
	ChildValue     *probePeerChildValue   `json:"child_value"`
}

type peerExecution struct {
	prepared      bool
	err           string
	paths         probePaths
	peerToken     string
	requestedPeer string
	peerDir       string
	t0            int64
	t1            int64
	result        *probePeerResult
}

type peerPlan struct {
	kind      string
	detail    map[string]any
	execution peerExecution
	paths     probePaths
	hasPaths  bool
}

func validPeerCommand(cmd []string) bool {
	if len(cmd) < 1 || len(cmd) > 64 {
		return false
	}
	for _, part := range cmd {
		if part == "" || len(part) > 4096 || strings.ContainsRune(part, '\x00') {
			return false
		}
	}
	return true
}

func requestedPeerValue(peer string) any {
	if peer == "" {
		return nil
	}
	return peer
}

func stringOrNil(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func peerCapability(ok bool, detail any) probePeerCapability {
	return probePeerCapability{OK: ok, Detail: detail}
}

func preparePeerProbe(dir, token, expectedValue string) (probePaths, error) {
	paths := newProbePaths(dir, token)
	request := probePeerRequest{
		Format:        ProbePeerRequestFormat,
		Token:         token,
		ExpectedValue: expectedValue,
		Reads:         64,
		StaleMS:       1000,
		CreatedAt:     canonical(time.Now()),
	}
	if err := atomicWriteJSON(paths.request, request); err != nil {
		probeCleanup(paths)
		return paths, fmt.Errorf("peer request write failed: %v", err)
	}
	if err := atomicWriteJSON(paths.parentValue, map[string]any{"token": token, "value": expectedValue}); err != nil {
		probeCleanup(paths)
		return paths, fmt.Errorf("peer parent value write failed: %v", err)
	}
	parentLock, err := os.OpenFile(paths.parentLock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		probeCleanup(paths)
		return paths, fmt.Errorf("peer lock setup failed: %v", err)
	}
	_, _ = parentLock.WriteString(fmt.Sprintf(`{"owner":"probe-parent","token":%q}`, token))
	_ = parentLock.Close()
	staleLock, err := os.OpenFile(paths.staleLock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		probeCleanup(paths)
		return paths, fmt.Errorf("peer lock setup failed: %v", err)
	}
	_, _ = staleLock.WriteString(`{"owner":"stale","token":"stale"}`)
	_ = staleLock.Close()
	staleTime := time.Now().Add(-probePeerStaleBackdate)
	_ = os.Chtimes(paths.staleLock, staleTime, staleTime)
	return paths, nil
}

func executePeerProbe(dir, peerDir string, peerCmd []string, token, requestedPeer string) peerExecution {
	execution := peerExecution{
		paths:         newProbePaths(dir, token),
		peerToken:     token,
		requestedPeer: requestedPeer,
		peerDir:       peerDir,
	}
	paths, err := preparePeerProbe(dir, token, token+":peer-value")
	execution.paths = paths
	if err != nil {
		execution.err = err.Error()
		return execution
	}
	execution.prepared = true
	ctx, cancel := context.WithTimeout(context.Background(), probePeerTimeout)
	defer cancel()
	args := append(append([]string{}, peerCmd[1:]...), peerDir, token)
	command := exec.CommandContext(ctx, peerCmd[0], args...)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	started := time.Now()
	runErr := command.Run()
	finished := time.Now()
	execution.t0 = started.UnixMilli()
	execution.t1 = finished.UnixMilli()
	output := strings.TrimSpace(stdout.String())
	line := ""
	if output != "" {
		lines := strings.Split(output, "\n")
		line = strings.TrimSpace(lines[len(lines)-1])
	}
	if line == "" {
		if runErr != nil {
			execution.err = fmt.Sprintf("peer did not finish: %v (%s)", runErr, strings.TrimSpace(stderr.String()))
		} else {
			execution.err = "peer produced no JSON result"
		}
		return execution
	}
	var result probePeerResult
	if decodeErr := json.Unmarshal([]byte(line), &result); decodeErr != nil {
		execution.err = fmt.Sprintf("peer result cannot be parsed: %v", decodeErr)
		return execution
	}
	if runErr != nil {
		execution.err = fmt.Sprintf("peer exited: %v (%s)", runErr, strings.TrimSpace(stderr.String()))
		return execution
	}
	if result.Format != ProbePeerResultFormat || result.Token != token {
		execution.err = "peer result format/token mismatch"
		return execution
	}
	if !result.OK {
		if result.Error != "" {
			execution.err = "peer failed: " + result.Error
		} else {
			execution.err = "peer failed: unknown"
		}
		return execution
	}
	if result.Host == "" {
		execution.err = "peer result host is missing"
		return execution
	}
	execution.result = &result
	return execution
}

func buildPeerPlan(dir string, options ProbeOptions, storeReady bool) peerPlan {
	requestedPeer := requestedPeerValue(options.Peer)
	scope := options.Scope
	if scope == "" {
		scope = "same-host"
	}
	if scope != "multi-host" {
		return peerPlan{
			kind:   "not_run",
			detail: map[string]any{"reason": "same-host scope", "peer": requestedPeer},
		}
	}
	if !storeReady {
		return peerPlan{
			kind:   "not_run",
			detail: map[string]any{"reason": "store directory is unavailable", "peer": requestedPeer},
		}
	}
	if options.PeerCmd == nil {
		reason := "no second host configured"
		if options.Peer != "" {
			reason = "peer runner not configured"
		}
		return peerPlan{
			kind:   "not_run",
			detail: map[string]any{"reason": reason, "peer": requestedPeer},
		}
	}
	if !validPeerCommand(options.PeerCmd) {
		return peerPlan{
			kind:   "fail",
			detail: map[string]any{"error": "peer command must be a non-empty JSON array of strings", "peer": requestedPeer},
		}
	}
	peerDir := options.PeerDir
	if peerDir == "" || len(peerDir) > 4096 || strings.ContainsRune(peerDir, '\x00') {
		peerDir = dir
	}
	token := randomToken()
	execution := executePeerProbe(dir, peerDir, options.PeerCmd, token, options.Peer)
	return peerPlan{
		kind:      "execute",
		execution: execution,
		paths:     execution.paths,
		hasPaths:  true,
	}
}

func (plan peerPlan) crossHostChecks(parentHost string) (ProbeCheck, ProbeCheck) {
	if plan.kind == "not_run" {
		return probeCheck("cross_host_visibility", "NOT_RUN", plan.detail),
			probeCheck("cross_host_clock_offset", "NOT_RUN", plan.detail)
	}
	if plan.kind == "fail" {
		return probeCheck("cross_host_visibility", "FAIL", plan.detail),
			probeCheck("cross_host_clock_offset", "FAIL", plan.detail)
	}
	return evaluateCrossHostChecks(plan.execution, parentHost)
}

func evaluateCrossHostChecks(execution peerExecution, parentHost string) (ProbeCheck, ProbeCheck) {
	if execution.err != "" {
		detail := map[string]any{
			"error":    execution.err,
			"peer":     requestedPeerValue(execution.requestedPeer),
			"peer_dir": execution.peerDir,
		}
		return probeCheck("cross_host_visibility", "FAIL", detail),
			probeCheck("cross_host_clock_offset", "FAIL", detail)
	}
	peer := execution.result
	if peer == nil {
		detail := map[string]any{
			"error":    "peer result is missing",
			"peer":     requestedPeerValue(execution.requestedPeer),
			"peer_dir": execution.peerDir,
		}
		return probeCheck("cross_host_visibility", "FAIL", detail),
			probeCheck("cross_host_clock_offset", "FAIL", detail)
	}
	peerHost := peer.Host
	peerPlatform := stringOrNil(peer.Platform)
	peerImpl := stringOrNil(peer.Impl)
	var peerPID any = nil
	if peer.PID != 0 {
		peerPID = peer.PID
	}
	if strings.EqualFold(peerHost, parentHost) {
		detail := map[string]any{
			"error":         "peer is the same host",
			"peer":          requestedPeerValue(execution.requestedPeer),
			"peer_host":     peerHost,
			"parent_host":   parentHost,
			"peer_platform": peerPlatform,
			"peer_impl":     peerImpl,
			"peer_pid":      peerPID,
			"peer_dir":      execution.peerDir,
		}
		return probeCheck("cross_host_visibility", "FAIL", detail),
			probeCheck("cross_host_clock_offset", "FAIL", detail)
	}

	caps := peer.Capabilities
	requiredCaps := map[string]bool{
		"store_dir":        caps.StoreDir.OK,
		"exclusive_create": caps.ExclusiveCreate.OK,
		"atomic_replace":   caps.AtomicReplace.OK,
		"file_fsync":       caps.FileFsync.OK,
		"exclusive_lock":   caps.ExclusiveLock.OK,
		"stale_takeover":   caps.StaleTakeover.OK,
	}
	capOrder := []string{
		"store_dir",
		"exclusive_create",
		"atomic_replace",
		"file_fsync",
		"exclusive_lock",
		"stale_takeover",
	}
	dirFsyncStatus := caps.DirFsync.Status
	if dirFsyncStatus == "" {
		dirFsyncStatus = "MISSING"
	}

	childValueSeen := false
	childValueErr := ""
	childRaw, childReadErr := os.ReadFile(execution.paths.childValue)
	if childReadErr != nil {
		childValueErr = childReadErr.Error()
	} else {
		var childValue probePeerChildValue
		if err := json.Unmarshal(childRaw, &childValue); err != nil {
			childValueErr = err.Error()
		} else if childValue.Token != execution.peerToken || childValue.PID != peer.PID || childValue.Host != peerHost {
			childValueErr = "child value token/pid/host mismatch"
		} else {
			childValueSeen = true
		}
	}
	parentLockPreserved := false
	if raw, err := os.ReadFile(execution.paths.parentLock); err == nil {
		var lock struct {
			Owner string `json:"owner"`
			Token string `json:"token"`
		}
		if json.Unmarshal(raw, &lock) == nil {
			parentLockPreserved = lock.Owner == "probe-parent" && lock.Token == execution.peerToken
		}
	}
	staleLockTaken := false
	if raw, err := os.ReadFile(execution.paths.staleLock); err == nil {
		var stale struct {
			Owner string `json:"owner"`
			Token string `json:"token"`
		}
		if json.Unmarshal(raw, &stale) == nil {
			staleLockTaken = stale.Owner == "probe-peer" && stale.Token == execution.peerToken
		}
	}
	visibility := peer.Visibility
	peerVisible := visibility.OK && visibility.Reads > 0 && visibility.Mismatches == 0 && visibility.PartialReads == 0
	capsOK := true
	for _, id := range capOrder {
		if !requiredCaps[id] {
			capsOK = false
		}
	}
	visibilityOK := peerVisible && childValueSeen && parentLockPreserved && staleLockTaken && capsOK
	capDetail := map[string]any{
		"store_dir":        requiredCaps["store_dir"],
		"exclusive_create": requiredCaps["exclusive_create"],
		"atomic_replace":   requiredCaps["atomic_replace"],
		"file_fsync":       requiredCaps["file_fsync"],
		"exclusive_lock":   requiredCaps["exclusive_lock"],
		"stale_takeover":   requiredCaps["stale_takeover"],
		"dir_fsync":        dirFsyncStatus,
	}
	visibilityDetail := map[string]any{
		"peer":                  requestedPeerValue(execution.requestedPeer),
		"peer_host":             peerHost,
		"peer_platform":         peerPlatform,
		"peer_impl":             peerImpl,
		"peer_pid":              peerPID,
		"peer_dir":              execution.peerDir,
		"reads":                 visibility.Reads,
		"mismatches":            visibility.Mismatches,
		"partial_reads":         visibility.PartialReads,
		"child_value_seen":      childValueSeen,
		"parent_lock_preserved": parentLockPreserved,
		"stale_lock_owner":      staleLockTaken,
		"capabilities":          capDetail,
	}
	if !visibilityOK {
		problems := []string{}
		if !peerVisible {
			problems = append(problems, "peer did not observe the parent value")
		}
		if !childValueSeen {
			message := "parent did not observe the peer value"
			if childValueErr != "" {
				message += ": " + childValueErr
			}
			problems = append(problems, message)
		}
		if !parentLockPreserved {
			problems = append(problems, "live parent lock was not preserved")
		}
		if !staleLockTaken {
			problems = append(problems, "stale lock takeover was not visible to the parent")
		}
		for _, id := range capOrder {
			if !requiredCaps[id] {
				problems = append(problems, "peer capability "+id+" failed")
			}
		}
		visibilityDetail["error"] = strings.Join(problems, "; ")
	}

	mono := peer.Monotonic
	wallMono := peer.WallMonotonic
	validTimes := peer.StartedWallMS > 0 && peer.FinishedWallMS > 0 && execution.t0 > 0 && execution.t1 > 0
	var offset int64
	var uncertainty int64
	if validTimes {
		offset = int64(math.Round(float64((peer.StartedWallMS-execution.t0)+(peer.FinishedWallMS-execution.t1)) / 2.0))
		uncertainty = int64(math.Round(float64(execution.t1-execution.t0) / 2.0))
	}
	peerClockOK := mono.OK && wallMono.OK
	offsetOK := validTimes && absInt64(offset) <= crossHostClockTolMS && uncertainty <= crossHostClockTolMS
	clockOK := peerClockOK && offsetOK
	var offsetValue any = nil
	var absoluteOffsetValue any = nil
	var uncertaintyValue any = nil
	var rttValue any = nil
	if validTimes {
		offsetValue = offset
		absoluteOffsetValue = absInt64(offset)
		uncertaintyValue = uncertainty
		rttValue = execution.t1 - execution.t0
	}
	clockDetail := map[string]any{
		"peer":                    requestedPeerValue(execution.requestedPeer),
		"peer_host":               peerHost,
		"peer_platform":           peerPlatform,
		"peer_impl":               peerImpl,
		"offset_ms":               offsetValue,
		"absolute_offset_ms":      absoluteOffsetValue,
		"tolerance_ms":            crossHostClockTolMS,
		"uncertainty_ms":          uncertaintyValue,
		"rtt_ms":                  rttValue,
		"peer_monotonic_ok":       mono.OK,
		"peer_wall_monotonic_ok":  wallMono.OK,
		"peer_monotonic_delta_ms": mono.DeltaMS,
		"peer_wall_skew_ms":       wallMono.SkewMS,
	}
	if !clockOK {
		problems := []string{}
		if !mono.OK {
			problems = append(problems, "peer monotonic clock check failed")
		}
		if !wallMono.OK {
			problems = append(problems, "peer wall/monotonic consistency check failed")
		}
		if !validTimes {
			problems = append(problems, "peer clock timestamps are missing")
		} else if absInt64(offset) > crossHostClockTolMS {
			problems = append(problems, fmt.Sprintf("peer wall clock offset %d ms exceeds %d ms", offset, crossHostClockTolMS))
		} else if uncertainty > crossHostClockTolMS {
			problems = append(problems, fmt.Sprintf("clock measurement uncertainty %d ms exceeds %d ms", uncertainty, crossHostClockTolMS))
		}
		clockDetail["error"] = strings.Join(problems, "; ")
	}
	return probeCheck("cross_host_visibility", passFail(visibilityOK), visibilityDetail),
		probeCheck("cross_host_clock_offset", passFail(clockOK), clockDetail)
}

func absInt64(value int64) int64 {
	if value < 0 {
		return -value
	}
	return value
}

func runPeerCapabilities(dir string, paths probePaths, staleMS int64, token string) probePeerCapabilities {
	caps := probePeerCapabilities{}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		caps.StoreDir = peerCapability(false, map[string]any{"error": err.Error()})
	} else if stat, err := os.Stat(dir); err != nil || !stat.IsDir() {
		detail := "not a directory"
		if err != nil {
			detail = err.Error()
		}
		caps.StoreDir = peerCapability(false, map[string]any{"error": detail})
	} else {
		caps.StoreDir = peerCapability(true, nil)
	}

	exclusiveOK := false
	fileFsyncOK := false
	var createDetail any
	handle, err := os.OpenFile(paths.create, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		createDetail = map[string]any{"error": err.Error()}
	} else {
		_, writeErr := handle.WriteString("mf-grant-quota-probe-peer\n")
		syncErr := handle.Sync()
		closeErr := handle.Close()
		if writeErr == nil && syncErr == nil && closeErr == nil {
			fileFsyncOK = true
		} else {
			createDetail = map[string]any{"fsync_error": fmt.Sprint(syncErr)}
		}
		second, secondErr := os.OpenFile(paths.create, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if secondErr == nil {
			_ = second.Close()
			createDetail = map[string]any{"error": "second exclusive create succeeded"}
		} else if errors.Is(secondErr, os.ErrExist) {
			exclusiveOK = true
		} else {
			createDetail = map[string]any{"error": secondErr.Error()}
		}
	}
	_ = os.Remove(paths.create)
	caps.ExclusiveCreate = peerCapability(exclusiveOK, createDetail)
	var fsyncDetail any
	if !fileFsyncOK {
		fsyncDetail = map[string]any{"error": "fsync failed"}
	}
	caps.FileFsync = peerCapability(fileFsyncOK, fsyncDetail)

	replaceOK := true
	var replaceDetail any
	for version := 1; version <= 2; version++ {
		payload := map[string]any{"token": token, "version": version, "padding": strings.Repeat("x", 4096)}
		raw, _ := json.Marshal(payload)
		temp, openErr := os.OpenFile(paths.replaceTemp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if openErr != nil {
			replaceOK = false
			replaceDetail = map[string]any{"error": openErr.Error(), "version": version}
			break
		}
		_, writeErr := temp.Write(append(raw, '\n'))
		syncErr := temp.Sync()
		closeErr := temp.Close()
		if writeErr != nil || syncErr != nil || closeErr != nil {
			replaceOK = false
			replaceDetail = map[string]any{"error": "write/sync failed", "version": version}
			break
		}
		if renameErr := os.Rename(paths.replaceTemp, paths.replace); renameErr != nil {
			replaceOK = false
			replaceDetail = map[string]any{"error": renameErr.Error(), "version": version}
			break
		}
		readBack, readErr := os.ReadFile(paths.replace)
		if readErr != nil {
			replaceOK = false
			replaceDetail = map[string]any{"error": readErr.Error(), "version": version}
			break
		}
		var parsed map[string]any
		if json.Unmarshal(readBack, &parsed) != nil {
			replaceOK = false
			replaceDetail = map[string]any{"error": "read-back is not JSON", "version": version}
			break
		}
		if parsed["token"] != token || intOf(parsed["version"]) != version {
			replaceOK = false
			replaceDetail = map[string]any{"error": "read-back mismatch", "version": version}
			break
		}
	}
	_ = os.Remove(paths.replace)
	_ = os.Remove(paths.replaceTemp)
	caps.AtomicReplace = peerCapability(replaceOK, replaceDetail)

	dirFsync := "UNSUPPORTED"
	var dirFsyncDetail any
	if dirHandle, err := os.Open(dir); err != nil {
		dirFsyncDetail = map[string]any{"error": err.Error()}
	} else {
		if syncErr := dirHandle.Sync(); syncErr != nil {
			dirFsyncDetail = map[string]any{"error": syncErr.Error()}
		} else {
			dirFsync = "PASS"
		}
		_ = dirHandle.Close()
	}
	caps.DirFsync = probePeerCapability{Status: dirFsync, Detail: dirFsyncDetail}

	if live, err := os.OpenFile(paths.parentLock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err == nil {
		_, _ = live.WriteString("peer-took-live-lock")
		_ = live.Close()
		_ = os.Remove(paths.parentLock)
		caps.ExclusiveLock = peerCapability(false, map[string]any{"error": "live parent lock was not exclusive"})
	} else if errors.Is(err, os.ErrExist) {
		caps.ExclusiveLock = peerCapability(true, nil)
	} else {
		caps.ExclusiveLock = peerCapability(false, map[string]any{"error": err.Error()})
	}

	info, statErr := os.Stat(paths.staleLock)
	if statErr != nil {
		caps.StaleTakeover = peerCapability(false, map[string]any{"error": statErr.Error()})
	} else if time.Since(info.ModTime()) <= time.Duration(staleMS)*time.Millisecond {
		caps.StaleTakeover = peerCapability(false, map[string]any{"error": "stale lock is still fresh"})
	} else if removeErr := os.Remove(paths.staleLock); removeErr != nil {
		caps.StaleTakeover = peerCapability(false, map[string]any{"error": removeErr.Error()})
	} else if staleHandle, createErr := os.OpenFile(paths.staleLock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); createErr != nil {
		caps.StaleTakeover = peerCapability(false, map[string]any{"error": createErr.Error()})
	} else {
		_, _ = staleHandle.WriteString(fmt.Sprintf(`{"owner":"probe-peer","token":%q}`, token))
		_ = staleHandle.Close()
		taken := false
		if raw, err := os.ReadFile(paths.staleLock); err == nil {
			var stale struct {
				Owner string `json:"owner"`
				Token string `json:"token"`
			}
			taken = json.Unmarshal(raw, &stale) == nil && stale.Owner == "probe-peer" && stale.Token == token
		}
		if taken {
			caps.StaleTakeover = peerCapability(true, nil)
		} else {
			caps.StaleTakeover = peerCapability(false, map[string]any{"error": "stale takeover token mismatch"})
		}
	}
	return caps
}

// ProbePeer is the second-host half of the cross-host probe. It is invoked
// through the hidden __probe-peer argv mode by the parent implementation.
func ProbePeer(dir, token string) (map[string]any, *Error) {
	if dir == "" || token == "" {
		return nil, newError("E_PROTO", "invalid_probe_peer", "probe peer requires dir and token", false, nil)
	}
	paths := newProbePaths(dir, token)
	startedWall := time.Now()
	startedMono := time.Now()
	host := hostnameOrUnknown()
	result := &probePeerResult{
		Format:        ProbePeerResultFormat,
		OK:            true,
		Token:         token,
		Host:          host,
		Platform:      runtime.GOOS + "/" + runtime.GOARCH,
		Impl:          "go",
		PID:           os.Getpid(),
		StartedWallMS: startedWall.UnixMilli(),
		StartedMonoMS: float64(startedMono.UnixMilli()),
		Capabilities:  probePeerCapabilities{},
		Visibility:    probePeerVisibility{},
		Monotonic:     probePeerMonotonic{},
		WallMonotonic: probePeerWallMonotonic{},
	}
	defer func() {
		_ = os.Remove(paths.create)
		_ = os.Remove(paths.replace)
		_ = os.Remove(paths.replaceTemp)
	}()
	rawRequest, err := os.ReadFile(paths.request)
	if err != nil {
		return nil, unavailable("probe_peer_unavailable", "probe peer cannot read its request", map[string]any{"error": err.Error()})
	}
	var request probePeerRequest
	if err := json.Unmarshal(rawRequest, &request); err != nil || request.Format != ProbePeerRequestFormat || request.Token != token {
		return nil, newError("E_PROTO", "invalid_probe_peer", "probe peer request is invalid", false, nil)
	}
	reads := request.Reads
	if reads <= 0 || reads > 4096 {
		reads = 64
	}
	staleMS := request.StaleMS
	if staleMS <= 0 {
		staleMS = 1000
	}
	result.Capabilities = runPeerCapabilities(dir, paths, staleMS, token)

	for index := 0; index < reads; index++ {
		result.Visibility.Reads++
		raw, readErr := os.ReadFile(paths.parentValue)
		if readErr != nil {
			result.Visibility.PartialReads++
			continue
		}
		var value struct {
			Token string `json:"token"`
			Value string `json:"value"`
		}
		if json.Unmarshal(raw, &value) != nil {
			result.Visibility.PartialReads++
			continue
		}
		if value.Token != token || value.Value != request.ExpectedValue {
			result.Visibility.Mismatches++
		}
		if index%8 == 7 {
			time.Sleep(time.Millisecond)
		}
	}
	result.Visibility.OK = result.Visibility.PartialReads == 0 && result.Visibility.Mismatches == 0 && result.Visibility.Reads > 0

	monoFirst := time.Now()
	time.Sleep(20 * time.Millisecond)
	monoSecond := time.Now()
	monoDelta := monoSecond.Sub(monoFirst)
	result.Monotonic = probePeerMonotonic{
		OK:      monoDelta >= 10*time.Millisecond,
		DeltaMS: float64(monoDelta) / float64(time.Millisecond),
	}

	finishedWallForValue := time.Now().UnixMilli()
	childValue := &probePeerChildValue{
		Token:  token,
		PID:    os.Getpid(),
		Host:   host,
		WallMS: finishedWallForValue,
		MonoMS: time.Now().UnixMilli(),
	}
	if writeErr := atomicWriteJSON(paths.childValue, childValue); writeErr != nil {
		return nil, writeErr
	}
	result.ChildValue = childValue

	finishedWall := time.Now()
	finishedMono := time.Now()
	result.FinishedWallMS = finishedWall.UnixMilli()
	result.FinishedMonoMS = float64(finishedMono.UnixMilli())
	wallDelta := finishedWall.Sub(startedWall)
	monoDeltaTotal := finishedMono.Sub(startedMono)
	skew := wallDelta - monoDeltaTotal
	if skew < 0 {
		skew = -skew
	}
	result.WallMonotonic = probePeerWallMonotonic{
		OK:               skew <= time.Duration(peerWallMonoTolMS)*time.Millisecond,
		WallDeltaMS:      wallDelta.Milliseconds(),
		MonotonicDeltaMS: monoDeltaTotal.Milliseconds(),
		SkewMS:           skew.Milliseconds(),
		ToleranceMS:      peerWallMonoTolMS,
	}
	out := map[string]any{}
	raw, _ := json.Marshal(result)
	_ = json.Unmarshal(raw, &out)
	return out, nil
}
