//go:build !windows

package main

// The M3.2 bench is a Windows-slice measurement. These stubs keep the command
// buildable for a non-Windows `go vet`/`go build` check without emitting a
// fabricated RSS number.

type rssSampler struct{}

func processMemory(pid int) (workingSet, peakWorkingSet uint64, err error) {
	return 0, 0, nil
}

func startRSSSampler(pid int) *rssSampler {
	return &rssSampler{}
}

func stopRSSSampler(sampler *rssSampler) (uint64, uint64) {
	return 0, 0
}
