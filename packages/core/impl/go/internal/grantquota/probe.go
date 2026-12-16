// M2.4 shared-volume capability probe for the Go implementation.
//
// This file mirrors packages/core/impl/node/src/grant-quota-probe.mjs. Shared
// mode may only start after every same-host check below passes on the actual
// state directory; a missing/invalid/failed evidence file fails closed.
// Multi-host checks run only through an explicit peer command; without one they
// remain NOT_RUN.
package grantquota

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	ProbeFormat        = "mf-grant-quota-probe/1"
	ProbeFile          = "probe.json"
	ProbeMultiHostFile = "probe.multi-host.json"
	ProbeChildFormat   = "mf-grant-quota-probe-child/1"
	probeChildArg      = "__probe-child"
	probeChildTimeout  = 20 * time.Second
)

var probeCheckIDs = []string{
	"store_dir",
	"exclusive_create",
	"atomic_replace",
	"file_fsync",
	"dir_fsync",
	"multi_process_visibility",
	"exclusive_lock",
	"lock_timeout",
	"stale_takeover",
	"monotonic_clock",
	"wall_clock_consistency",
	"cross_process_clock_offset",
	"cross_host_visibility",
	"cross_host_clock_offset",
	"evidence_persist",
}

var requiredSameHostChecks = []string{
	"store_dir",
	"exclusive_create",
	"atomic_replace",
	"file_fsync",
	"multi_process_visibility",
	"exclusive_lock",
	"lock_timeout",
	"stale_takeover",
	"monotonic_clock",
	"wall_clock_consistency",
	"cross_process_clock_offset",
	"evidence_persist",
}

// ProbeCheck is one capability observation.
type ProbeCheck struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Detail any    `json:"detail"`
}

// ProbeResult is the persisted capability-probe result.
type ProbeResult struct {
	Format       string       `json:"format"`
	Status       string       `json:"status"`
	Scope        string       `json:"scope"`
	Host         string       `json:"host"`
	Platform     string       `json:"platform"`
	Impl         string       `json:"impl"`
	Dir          string       `json:"dir"`
	PID          int          `json:"pid"`
	Token        string       `json:"token"`
	StartedAt    string       `json:"started_at"`
	FinishedAt   string       `json:"finished_at"`
	ElapsedMS    int64        `json:"elapsed_ms"`
	Checks       []ProbeCheck `json:"checks"`
	Persisted    bool         `json:"persisted"`
	EvidenceFile *string      `json:"evidence_file"`
}

// ToMap projects the result for the CLI JSON line.
func (result *ProbeResult) ToMap() map[string]any {
	raw, _ := json.Marshal(result)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return out
}

type probePaths struct {
	request     string
	parentLock  string
	staleLock   string
	parentValue string
	childValue  string
	childLock   string
	create      string
	replace     string
	replaceTemp string
}

func newProbePaths(dir, token string) probePaths {
	prefix := filepath.Join(dir, ".probe-"+token)
	return probePaths{
		request:     prefix + ".request.json",
		parentLock:  prefix + ".parent.lock",
		staleLock:   prefix + ".stale.lock",
		parentValue: prefix + ".parent-value.json",
		childValue:  prefix + ".child-value.json",
		childLock:   prefix + ".child.lock",
		create:      prefix + ".create",
		replace:     prefix + ".replace.json",
		replaceTemp: prefix + ".replace.tmp",
	}
}

type probeRequest struct {
	Format        string `json:"format"`
	Token         string `json:"token"`
	ExpectedValue string `json:"expected_value"`
	Reads         int    `json:"reads"`
	StaleMS       int64  `json:"stale_ms"`
	CreatedAt     string `json:"created_at"`
}

type probeChildResult struct {
	Format         string `json:"format"`
	Token          string `json:"token"`
	PID            int    `json:"pid"`
	StartedWallMS  int64  `json:"started_wall_ms"`
	StartedMonoMS  int64  `json:"started_mono_ms"`
	FinishedWallMS int64  `json:"finished_wall_ms"`
	FinishedMonoMS int64  `json:"finished_mono_ms"`
	Visibility     struct {
		OK           bool `json:"ok"`
		Reads        int  `json:"reads"`
		Mismatches   int  `json:"mismatches"`
		PartialReads int  `json:"partial_reads"`
	} `json:"visibility"`
	ExclusiveLock struct {
		OK     bool `json:"ok"`
		Detail any  `json:"detail"`
	} `json:"exclusive_lock"`
	LiveLockBlocked struct {
		OK        bool  `json:"ok"`
		ElapsedMS int64 `json:"elapsed_ms"`
		Detail    any   `json:"detail"`
	} `json:"live_lock_blocked"`
	StaleTakeover struct {
		OK     bool `json:"ok"`
		Detail any  `json:"detail"`
	} `json:"stale_takeover"`
}

func probeCheck(id, status string, detail any) ProbeCheck {
	return ProbeCheck{ID: id, Status: status, Detail: detail}
}

func probeCleanup(paths probePaths) {
	for _, file := range []string{
		paths.request, paths.parentLock, paths.staleLock, paths.parentValue,
		paths.childValue, paths.childLock, paths.create, paths.replace, paths.replaceTemp,
	} {
		_ = os.Remove(file)
	}
}

func runProbeChildProcess(dir, token string) (*probeChildResult, probePaths, error) {
	paths := newProbePaths(dir, token)
	request := probeRequest{
		Format:        ProbeChildFormat,
		Token:         token,
		ExpectedValue: token + ":value",
		Reads:         64,
		StaleMS:       1000,
		CreatedAt:     canonical(time.Now()),
	}
	if writeErr := atomicWriteJSON(paths.request, request); writeErr != nil {
		probeCleanup(paths)
		return nil, paths, writeErr
	}
	if writeErr := atomicWriteJSON(paths.parentValue, map[string]any{"token": token, "value": request.ExpectedValue}); writeErr != nil {
		probeCleanup(paths)
		return nil, paths, writeErr
	}
	parentLock, err := os.OpenFile(paths.parentLock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		probeCleanup(paths)
		return nil, paths, err
	}
	_, _ = parentLock.WriteString(fmt.Sprintf(`{"owner":"probe-parent","token":%q}`, token))
	_ = parentLock.Close()
	staleLock, err := os.OpenFile(paths.staleLock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		probeCleanup(paths)
		return nil, paths, err
	}
	_, _ = staleLock.WriteString(`{"owner":"stale","token":"stale"}`)
	_ = staleLock.Close()
	staleTime := time.Now().Add(-5 * time.Second)
	_ = os.Chtimes(paths.staleLock, staleTime, staleTime)

	executable, err := os.Executable()
	if err != nil {
		probeCleanup(paths)
		return nil, paths, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), probeChildTimeout)
	defer cancel()
	command := exec.CommandContext(ctx, executable, probeChildArg, dir, token)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	runErr := command.Run()
	output := strings.TrimSpace(stdout.String())
	line := ""
	if output != "" {
		lines := strings.Split(output, "\n")
		line = strings.TrimSpace(lines[len(lines)-1])
	}
	if line == "" {
		if runErr != nil {
			return nil, paths, fmt.Errorf("probe child did not finish: %v (%s)", runErr, strings.TrimSpace(stderr.String()))
		}
		return nil, paths, errors.New("probe child produced no JSON result")
	}
	var child probeChildResult
	if decodeErr := json.Unmarshal([]byte(line), &child); decodeErr != nil {
		return nil, paths, fmt.Errorf("probe child result cannot be parsed: %v", decodeErr)
	}
	if child.Format != ProbeChildFormat || child.Token != token {
		return nil, paths, errors.New("probe child result token/format mismatch")
	}
	if runErr != nil {
		return &child, paths, fmt.Errorf("probe child exited: %v", runErr)
	}
	return &child, paths, nil
}

// RunVolumeProbe probes the volume behind dir. It never panics for a volume
// failure; the returned result carries FAIL/NOT_RUN checks instead.
func RunVolumeProbe(dir, scope string) *ProbeResult {
	return RunVolumeProbeWithOptions(dir, ProbeOptions{Scope: scope})
}

// RunVolumeProbeWithOptions probes the volume behind dir with peer options.
// Without a peer command, multi-host checks are NOT_RUN.
func RunVolumeProbeWithOptions(dir string, options ProbeOptions) *ProbeResult {
	scope := options.Scope
	if scope != "multi-host" {
		scope = "same-host"
	}
	options.Scope = scope
	startedWall := time.Now()
	startedMono := time.Now()
	token := randomToken()
	paths := newProbePaths(dir, token)
	checks := make([]ProbeCheck, 0, len(probeCheckIDs))
	result := &ProbeResult{
		Format:    ProbeFormat,
		Status:    "FAIL",
		Scope:     scope,
		Host:      hostnameOrUnknown(),
		Platform:  runtime.GOOS + "/" + runtime.GOARCH,
		Impl:      "go",
		Dir:       dir,
		PID:       os.Getpid(),
		Token:     token,
		StartedAt: canonical(startedWall),
	}
	defer probeCleanup(paths)

	storeReady := false
	if err := os.MkdirAll(dir, 0o700); err != nil {
		checks = append(checks, probeCheck("store_dir", "FAIL", map[string]any{"error": err.Error()}))
	} else {
		storeReady = true
		checks = append(checks, probeCheck("store_dir", "PASS", nil))
	}

	if storeReady {
		exclusiveOK := false
		fileFsyncOK := false
		var exclusiveDetail any
		handle, err := os.OpenFile(paths.create, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			exclusiveDetail = map[string]any{"error": err.Error()}
		} else {
			_, writeErr := handle.WriteString("mf-grant-quota-probe\n")
			syncErr := handle.Sync()
			closeErr := handle.Close()
			if writeErr == nil && syncErr == nil && closeErr == nil {
				fileFsyncOK = true
			} else {
				exclusiveDetail = map[string]any{"fsync_error": fmt.Sprint(syncErr)}
			}
			second, secondErr := os.OpenFile(paths.create, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if secondErr == nil {
				_ = second.Close()
				exclusiveDetail = map[string]any{"error": "second exclusive create succeeded"}
			} else if errors.Is(secondErr, os.ErrExist) {
				exclusiveOK = true
			} else {
				exclusiveDetail = map[string]any{"error": secondErr.Error()}
			}
		}
		_ = os.Remove(paths.create)
		checks = append(checks, probeCheck("exclusive_create", passFail(exclusiveOK), exclusiveDetail))
		checks = append(checks, probeCheck("file_fsync", passFail(fileFsyncOK), nil))

		replaceOK := true
		var replaceDetail any
		for version := 1; version <= 2; version++ {
			payload := map[string]any{"token": token, "version": version, "padding": strings.Repeat("x", 4096)}
			raw, _ := json.Marshal(payload)
			handle, err := os.OpenFile(paths.replaceTemp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err != nil {
				replaceOK = false
				replaceDetail = map[string]any{"error": err.Error(), "version": version}
				break
			}
			_, writeErr := handle.Write(append(raw, '\n'))
			syncErr := handle.Sync()
			closeErr := handle.Close()
			if writeErr != nil || syncErr != nil || closeErr != nil {
				replaceOK = false
				replaceDetail = map[string]any{"error": "write/sync failed", "version": version}
				break
			}
			if err := os.Rename(paths.replaceTemp, paths.replace); err != nil {
				replaceOK = false
				replaceDetail = map[string]any{"error": err.Error(), "version": version}
				break
			}
			readBack, err := os.ReadFile(paths.replace)
			if err != nil {
				replaceOK = false
				replaceDetail = map[string]any{"error": err.Error(), "version": version}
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
		checks = append(checks, probeCheck("atomic_replace", passFail(replaceOK), replaceDetail))

		dirFsync := "UNSUPPORTED"
		var dirFsyncDetail any
		if handle, err := os.Open(dir); err != nil {
			dirFsyncDetail = map[string]any{"error": err.Error()}
		} else {
			if syncErr := handle.Sync(); syncErr != nil {
				dirFsyncDetail = map[string]any{"error": syncErr.Error()}
			} else {
				dirFsync = "PASS"
			}
			_ = handle.Close()
		}
		checks = append(checks, probeCheck("dir_fsync", dirFsync, dirFsyncDetail))

		child, childPaths, childErr := runProbeChildProcess(dir, token)
		if childErr != nil {
			detail := map[string]any{"error": childErr.Error()}
			checks = append(checks,
				probeCheck("multi_process_visibility", "FAIL", detail),
				probeCheck("exclusive_lock", "FAIL", detail),
				probeCheck("lock_timeout", "FAIL", detail),
				probeCheck("stale_takeover", "FAIL", detail),
				probeCheck("cross_process_clock_offset", "FAIL", detail),
			)
		} else {
			defer probeCleanup(childPaths)
			childValueSeen := false
			var childValue struct {
				Token string `json:"token"`
				PID   int    `json:"pid"`
			}
			if raw, err := os.ReadFile(childPaths.childValue); err == nil {
				if json.Unmarshal(raw, &childValue) == nil {
					childValueSeen = childValue.Token == token && childValue.PID == child.PID
				}
			}
			visible := child.Visibility.OK && child.Visibility.PartialReads == 0 &&
				child.Visibility.Mismatches == 0 && child.Visibility.Reads > 0 && childValueSeen
			var visibilityDetail any
			if visible {
				visibilityDetail = map[string]any{"reads": child.Visibility.Reads}
			} else {
				visibilityDetail = map[string]any{
					"ok":               child.Visibility.OK,
					"reads":            child.Visibility.Reads,
					"mismatches":       child.Visibility.Mismatches,
					"partial_reads":    child.Visibility.PartialReads,
					"child_value_seen": childValueSeen,
				}
			}
			checks = append(checks, probeCheck("multi_process_visibility", passFail(visible), visibilityDetail))

			parentLockOwned := false
			if raw, err := os.ReadFile(childPaths.parentLock); err == nil {
				var lock struct {
					Owner string `json:"owner"`
					Token string `json:"token"`
				}
				if json.Unmarshal(raw, &lock) == nil {
					parentLockOwned = lock.Owner == "probe-parent" && lock.Token == token
				}
			}
			exclusiveOK = child.ExclusiveLock.OK && parentLockOwned
			checks = append(checks, probeCheck("exclusive_lock", passFail(exclusiveOK), map[string]any{
				"child_exclusive":            child.ExclusiveLock.OK,
				"live_parent_lock_preserved": parentLockOwned,
			}))

			lockTimeoutOK := child.LiveLockBlocked.OK && child.LiveLockBlocked.ElapsedMS <= 2500
			checks = append(checks, probeCheck("lock_timeout", passFail(lockTimeoutOK), map[string]any{
				"blocked":    child.LiveLockBlocked.OK,
				"elapsed_ms": child.LiveLockBlocked.ElapsedMS,
			}))

			staleOwner := false
			if raw, err := os.ReadFile(childPaths.staleLock); err == nil {
				var lock struct {
					Owner string `json:"owner"`
					Token string `json:"token"`
				}
				if json.Unmarshal(raw, &lock) == nil {
					staleOwner = lock.Owner == "probe-child" && lock.Token != "" && lock.Token != "stale"
				}
			}
			staleOK := child.StaleTakeover.OK && staleOwner
			checks = append(checks, probeCheck("stale_takeover", passFail(staleOK), map[string]any{
				"child_takeover":   child.StaleTakeover.OK,
				"stale_lock_owner": staleOwner,
			}))

			offset := child.StartedWallMS - startedWall.UnixMilli()
			if offset < 0 {
				offset = -offset
			}
			checks = append(checks, probeCheck("cross_process_clock_offset", passFail(offset <= 10_000), map[string]any{
				"offset_ms":    offset,
				"tolerance_ms": 10_000,
			}))
		}
	} else {
		for _, id := range []string{
			"exclusive_create", "atomic_replace", "file_fsync", "dir_fsync",
			"multi_process_visibility", "exclusive_lock", "lock_timeout",
			"stale_takeover", "cross_process_clock_offset",
		} {
			checks = append(checks, probeCheck(id, "NOT_RUN", map[string]any{"error": "store directory is unavailable"}))
		}
	}

	plan := buildPeerPlan(dir, options, storeReady)
	if plan.hasPaths {
		defer probeCleanup(plan.paths)
	}

	monotonicOK := false
	var monotonicDetail any
	first := time.Now()
	time.Sleep(20 * time.Millisecond)
	second := time.Now()
	monoDelta := second.Sub(first)
	monotonicOK = monoDelta >= 10*time.Millisecond
	monotonicDetail = map[string]any{"delta_ms": float64(monoDelta) / float64(time.Millisecond)}
	checks = append(checks, probeCheck("monotonic_clock", passFail(monotonicOK), monotonicDetail))

	finishedWall := time.Now()
	wallDelta := finishedWall.Sub(startedWall)
	monoWallDelta := finishedWall.Sub(startedMono)
	skew := wallDelta - monoWallDelta
	if skew < 0 {
		skew = -skew
	}
	checks = append(checks, probeCheck("wall_clock_consistency", passFail(skew <= 10*time.Second), map[string]any{
		"wall_delta_ms":      wallDelta.Milliseconds(),
		"monotonic_delta_ms": monoWallDelta.Milliseconds(),
		"skew_ms":            skew.Milliseconds(),
		"tolerance_ms":       10_000,
	}))

	crossVisibility, crossClock := plan.crossHostChecks(result.Host)
	checks = append(checks,
		crossVisibility,
		crossClock,
		probeCheck("evidence_persist", "PASS", nil),
	)
	result.Checks = checks
	result.Status = computeProbeStatus(checks, scope)
	result.FinishedAt = canonical(time.Now())
	result.ElapsedMS = time.Since(startedWall).Milliseconds()
	evidencePath := filepath.Join(dir, ProbeFile)
	if scope == "multi-host" {
		evidencePath = filepath.Join(dir, ProbeMultiHostFile)
	}
	persistErr := atomicWriteJSON(evidencePath, result)
	if persistErr != nil {
		for index := range checks {
			if checks[index].ID == "evidence_persist" {
				checks[index] = probeCheck("evidence_persist", "FAIL", map[string]any{"error": persistErr.Message})
			}
		}
		result.Status = computeProbeStatus(checks, scope)
		result.FinishedAt = canonical(time.Now())
		result.ElapsedMS = time.Since(startedWall).Milliseconds()
		persistErr = atomicWriteJSON(evidencePath, result)
	}
	result.Persisted = persistErr == nil
	if persistErr == nil {
		result.EvidenceFile = &evidencePath
	}
	return result
}

// RunProbeForStateDir probes <stateDir>/shared, the shared-store location.
func RunProbeForStateDir(stateDir, scope string) *ProbeResult {
	return RunProbeForStateDirWithOptions(stateDir, ProbeOptions{Scope: scope})
}

// RunProbeForStateDirWithOptions probes <stateDir>/shared with peer options.
func RunProbeForStateDirWithOptions(stateDir string, options ProbeOptions) *ProbeResult {
	return RunVolumeProbeWithOptions(sharedDir(stateDir), options)
}

func passFail(value bool) string {
	if value {
		return "PASS"
	}
	return "FAIL"
}

func computeProbeStatus(checks []ProbeCheck, scope string) string {
	required := requiredSameHostChecks
	if scope == "multi-host" {
		required = append(append([]string{}, requiredSameHostChecks...), "cross_host_visibility", "cross_host_clock_offset")
	}
	status := "PASS"
	byID := map[string]ProbeCheck{}
	for _, entry := range checks {
		byID[entry.ID] = entry
	}
	for _, id := range required {
		entry, ok := byID[id]
		if !ok || entry.Status == "FAIL" {
			return "FAIL"
		}
		if entry.Status != "PASS" && status == "PASS" {
			status = "NOT_RUN"
		}
	}
	return status
}

func hostnameOrUnknown() string {
	name, err := os.Hostname()
	if err != nil || name == "" {
		return "unknown"
	}
	return name
}

// ProbeChild is the second-process half of the probe. It is invoked through the
// hidden __probe-child argv mode by RunVolumeProbe.
func ProbeChild(dir, token string) (map[string]any, *Error) {
	if dir == "" || token == "" {
		return nil, newError("E_PROTO", "invalid_probe_child", "probe child requires dir and token", false, nil)
	}
	paths := newProbePaths(dir, token)
	defer func() {
		_ = os.Remove(paths.childLock)
	}()
	rawRequest, err := os.ReadFile(paths.request)
	if err != nil {
		return nil, unavailable("probe_child_unavailable", "probe child cannot read its request", map[string]any{"error": err.Error()})
	}
	var request probeRequest
	if err := json.Unmarshal(rawRequest, &request); err != nil || request.Token != token {
		return nil, newError("E_PROTO", "invalid_probe_child", "probe child request is invalid", false, nil)
	}
	startedWall := time.Now()
	startedMono := time.Now()
	child := probeChildResult{
		Format:        ProbeChildFormat,
		Token:         token,
		PID:           os.Getpid(),
		StartedWallMS: startedWall.UnixMilli(),
		StartedMonoMS: startedMono.UnixMilli(),
	}
	reads := request.Reads
	if reads <= 0 {
		reads = 64
	}
	for index := 0; index < reads; index++ {
		child.Visibility.Reads++
		raw, readErr := os.ReadFile(paths.parentValue)
		if readErr != nil {
			child.Visibility.PartialReads++
			continue
		}
		var value struct {
			Token string `json:"token"`
			Value string `json:"value"`
		}
		if json.Unmarshal(raw, &value) != nil {
			child.Visibility.PartialReads++
			continue
		}
		if value.Token != token || value.Value != request.ExpectedValue {
			child.Visibility.Mismatches++
		}
		if index%8 == 7 {
			time.Sleep(time.Millisecond)
		}
	}
	child.Visibility.OK = child.Visibility.PartialReads == 0 && child.Visibility.Mismatches == 0

	childLockHeld := false
	if handle, err := os.OpenFile(paths.childLock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err == nil {
		childLockHeld = true
		_, _ = handle.WriteString(token)
		_ = handle.Close()
		if second, secondErr := os.OpenFile(paths.childLock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); secondErr == nil {
			_ = second.Close()
			child.ExclusiveLock.OK = false
			child.ExclusiveLock.Detail = "second exclusive create succeeded"
		} else if errors.Is(secondErr, os.ErrExist) {
			child.ExclusiveLock.OK = true
		} else {
			child.ExclusiveLock.Detail = secondErr.Error()
		}
	} else {
		child.ExclusiveLock.Detail = err.Error()
	}
	if childLockHeld {
		_ = os.Remove(paths.childLock)
	}

	liveStarted := time.Now()
	if handle, err := os.OpenFile(paths.parentLock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err == nil {
		_, _ = handle.WriteString("child-took-live-lock")
		_ = handle.Close()
		child.LiveLockBlocked.OK = false
		child.LiveLockBlocked.Detail = "live parent lock was not exclusive"
		_ = os.Remove(paths.parentLock)
	} else if errors.Is(err, os.ErrExist) {
		child.LiveLockBlocked.OK = true
	} else {
		child.LiveLockBlocked.Detail = err.Error()
	}
	child.LiveLockBlocked.ElapsedMS = time.Since(liveStarted).Milliseconds()

	info, statErr := os.Stat(paths.staleLock)
	if statErr != nil {
		child.StaleTakeover.Detail = statErr.Error()
	} else if time.Since(info.ModTime()) <= time.Duration(request.StaleMS)*time.Millisecond {
		child.StaleTakeover.Detail = "stale lock is still fresh"
	} else if err := os.Remove(paths.staleLock); err != nil {
		child.StaleTakeover.Detail = err.Error()
	} else if handle, err := os.OpenFile(paths.staleLock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err != nil {
		child.StaleTakeover.Detail = err.Error()
	} else {
		_, _ = handle.WriteString(fmt.Sprintf(`{"owner":"probe-child","token":%q}`, token))
		_ = handle.Close()
		if raw, err := os.ReadFile(paths.staleLock); err == nil {
			var lock struct {
				Token string `json:"token"`
			}
			child.StaleTakeover.OK = json.Unmarshal(raw, &lock) == nil && lock.Token == token
		}
		if !child.StaleTakeover.OK {
			child.StaleTakeover.Detail = "stale takeover token mismatch"
		}
	}

	child.FinishedWallMS = time.Now().UnixMilli()
	child.FinishedMonoMS = time.Now().UnixMilli()
	if writeErr := atomicWriteJSON(paths.childValue, map[string]any{
		"token":   token,
		"pid":     os.Getpid(),
		"wall_ms": child.FinishedWallMS,
		"mono_ms": child.FinishedMonoMS,
	}); writeErr != nil {
		return nil, writeErr
	}
	out := map[string]any{}
	raw, _ := json.Marshal(child)
	_ = json.Unmarshal(raw, &out)
	return out, nil
}

func probeEvidencePath(stateDir, scope string) string {
	if scope == "multi-host" {
		return filepath.Join(sharedDir(stateDir), ProbeMultiHostFile)
	}
	return filepath.Join(sharedDir(stateDir), ProbeFile)
}

func validateProbeResult(result *ProbeResult, scope string) *Error {
	if result.Format != ProbeFormat {
		return newError("E_POLICY", "quota_store_unsupported", "probe evidence has an unsupported format", false, nil)
	}
	if result.Scope != "same-host" && result.Scope != "multi-host" {
		return newError("E_POLICY", "quota_store_unsupported", "probe evidence scope is invalid", false, nil)
	}
	if result.Scope != scope {
		return newError("E_POLICY", "quota_store_unsupported", "probe evidence scope mismatch", false, nil)
	}
	if result.Status != "PASS" && result.Status != "FAIL" && result.Status != "NOT_RUN" {
		return newError("E_POLICY", "quota_store_unsupported", "probe evidence status is invalid", false, nil)
	}
	if len(result.Checks) < len(probeCheckIDs) || len(result.Checks) > 64 {
		return newError("E_POLICY", "quota_store_unsupported", "probe evidence checks are invalid", false, nil)
	}
	allowed := map[string]bool{}
	for _, id := range probeCheckIDs {
		allowed[id] = true
	}
	seen := map[string]bool{}
	for _, entry := range result.Checks {
		if !allowed[entry.ID] {
			return newError("E_POLICY", "quota_store_unsupported", "probe evidence check is unknown", false, nil)
		}
		if seen[entry.ID] {
			return newError("E_POLICY", "quota_store_unsupported", "probe evidence check is duplicated", false, nil)
		}
		seen[entry.ID] = true
		if entry.Status != "PASS" && entry.Status != "FAIL" && entry.Status != "NOT_RUN" && entry.Status != "UNSUPPORTED" {
			return newError("E_POLICY", "quota_store_unsupported", "probe evidence check status is invalid", false, nil)
		}
	}
	for _, id := range requiredSameHostChecks {
		if !seen[id] {
			return newError("E_POLICY", "quota_store_unsupported", "probe evidence is incomplete", false, nil)
		}
	}
	return nil
}

// CheckProbeGate enforces the "only PASS evidence authorizes shared mode" rule.
func CheckProbeGate(stateDir, scope string) *Error {
	file := probeEvidencePath(stateDir, scope)
	raw, err := os.ReadFile(file)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return newError("E_POLICY", "quota_store_unsupported",
				"shared grant quota store has no capability probe evidence", false,
				map[string]any{"reason": "probe_missing", "scope": scope, "probe_status": nil})
		}
		return newError("E_POLICY", "quota_store_unsupported",
			"shared grant quota store probe evidence cannot be read", false,
			map[string]any{"reason": "probe_unreadable", "scope": scope, "probe_status": nil})
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var result ProbeResult
	if err := decoder.Decode(&result); err != nil {
		return newError("E_POLICY", "quota_store_unsupported",
			"shared grant quota store probe evidence is invalid", false,
			map[string]any{"reason": "probe_invalid", "scope": scope, "probe_status": nil, "detail": err.Error()})
	}
	if err := validateProbeResult(&result, scope); err != nil {
		return newError("E_POLICY", "quota_store_unsupported", err.Message, false,
			map[string]any{"reason": "probe_invalid", "scope": scope, "probe_status": nil, "detail": err.Message})
	}
	if result.Status != "PASS" {
		return newError("E_POLICY", "quota_store_unsupported",
			"shared grant quota store probe did not pass", false,
			map[string]any{
				"reason": "probe_not_pass", "scope": scope,
				"probe_status": result.Status, "detail": "probe status is " + result.Status,
			})
	}
	byID := map[string]string{}
	for _, entry := range result.Checks {
		byID[entry.ID] = entry.Status
	}
	required := requiredSameHostChecks
	if scope == "multi-host" {
		required = append(append([]string{}, requiredSameHostChecks...), "cross_host_visibility", "cross_host_clock_offset")
	}
	for _, id := range required {
		if byID[id] != "PASS" {
			return newError("E_POLICY", "quota_store_unsupported",
				"shared grant quota store probe check is not PASS", false,
				map[string]any{
					"reason": "probe_not_pass", "scope": scope,
					"probe_status": result.Status, "detail": "check " + id + " is " + byID[id],
				})
		}
	}
	return nil
}

func intOf(value any) int {
	switch typed := value.(type) {
	case float64:
		return int(typed)
	case int:
		return typed
	case json.Number:
		parsed, _ := typed.Int64()
		return int(parsed)
	default:
		return 0
	}
}
