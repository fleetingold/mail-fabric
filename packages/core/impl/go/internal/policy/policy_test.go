package policy

import "testing"

func TestInfo(t *testing.T) {
	info := Info()
	if info["v"] != Version {
		t.Fatalf("v = %v, want %d", info["v"], Version)
	}
	if info["capability"] != Capability {
		t.Fatalf("capability = %v, want %q", info["capability"], Capability)
	}
	if info["grant"] != "NOT_IMPLEMENTED" {
		t.Fatalf("grant = %v, want NOT_IMPLEMENTED", info["grant"])
	}
}
