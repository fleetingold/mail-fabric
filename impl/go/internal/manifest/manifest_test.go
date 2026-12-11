package manifest

import "testing"

func TestManifest(t *testing.T) {
	m := Get()
	if m.Protocol != "mf/0" {
		t.Fatalf("protocol = %q", m.Protocol)
	}
	if m.Impl.ID != "go" || m.Impl.Language != "go" || m.Impl.Status != "skeleton" {
		t.Fatalf("impl = %+v", m.Impl)
	}
	if len(m.Capabilities) == 0 || m.Capabilities[0] != "boundary-guard" {
		t.Fatalf("capabilities = %v", m.Capabilities)
	}
	if m.Conformance.Control != 0 {
		t.Fatalf("control = %d", m.Conformance.Control)
	}
}
