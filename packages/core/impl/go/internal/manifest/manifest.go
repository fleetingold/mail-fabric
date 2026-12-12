package manifest

type ImplInfo struct {
	ID       string `json:"id"`
	Language string `json:"language"`
	Version  string `json:"version"`
	Status   string `json:"status"`
	Build    string `json:"build"`
}

type Conformance struct {
	Control int      `json:"control"`
	Tiers   []string `json:"tiers"`
	Pending []string `json:"pending"`
}

type Limits struct {
	MaxFrameBytes int `json:"max_frame_bytes"`
	MaxBodyBytes  int `json:"max_body_bytes"`
}

type Manifest struct {
	Protocol     string      `json:"protocol"`
	Impl         ImplInfo    `json:"impl"`
	Capabilities []string    `json:"capabilities"`
	Conformance  Conformance `json:"conformance"`
	Limits       Limits      `json:"limits"`
}

func Get() Manifest {
	return Manifest{
		Protocol: "mf/0",
		Impl: ImplInfo{
			ID:       "go",
			Language: "go",
			Version:  "0.1.0-alpha.1",
			Status:   "skeleton",
			Build:    "go 1.22+; standard library only",
		},
		Capabilities: []string{"boundary-guard", "policy/1"},
		Conformance: Conformance{
			Control: 0,
			Tiers:   []string{"L0-static", "L1-control"},
			Pending: []string{"L2-behavior", "L3-interop", "L4-chaos"},
		},
		Limits: Limits{
			MaxFrameBytes: 1048576,
			MaxBodyBytes:  65536,
		},
	}
}
