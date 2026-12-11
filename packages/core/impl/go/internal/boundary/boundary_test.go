package boundary

import "testing"

func validWSL() Config {
	return Config{
		RealmID:              "wsl-b",
		Platform:             "wsl",
		StorePath:            "/home/agent/.local/share/mf/wsl-b",
		FSType:               "ext4",
		DirMode:              "0700",
		FileMode:             "0600",
		SharedWindowsMailbox: false,
		SharedRoleRegistry:   false,
		CredentialSource:     "none",
		Listen:               Listen{Kind: "unix", Address: ptr("/run/user/1000/mf/wsl-b.sock")},
		BackupPath:           ptr("/home/agent/.local/state/mf/backup"),
		CrossRealmPresence:   "coarse",
	}
}

func ptr(s string) *string { return &s }

func TestValidWSL(t *testing.T) {
	result, err := CheckConfig(validWSL())
	if err != nil {
		t.Fatal(err)
	}
	if !result.OK || len(result.Violations) != 0 {
		t.Fatalf("expected valid, got %+v", result)
	}
}

func TestMntCStoreRejected(t *testing.T) {
	c := validWSL()
	c.StorePath = "/mnt/c/Users/USER/AppData/Local/mf/wsl-b"
	result, err := CheckConfig(c)
	if err != nil {
		t.Fatal(err)
	}
	if result.OK {
		t.Fatal("expected violation")
	}
	found := false
	for _, v := range result.Violations {
		if v.Rule == "W1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing W1: %+v", result.Violations)
	}
}

func TestSharedRoleRegistryRejected(t *testing.T) {
	c := validWSL()
	c.SharedRoleRegistry = true
	result, err := CheckConfig(c)
	if err != nil {
		t.Fatal(err)
	}
	if result.OK {
		t.Fatal("expected violation")
	}
	found := false
	for _, v := range result.Violations {
		if v.Rule == "W4" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing W4: %+v", result.Violations)
	}
}
