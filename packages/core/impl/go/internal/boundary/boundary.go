package boundary

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

type Config struct {
	RealmID              string  `json:"realm_id"`
	Platform             string  `json:"platform"`
	StorePath            string  `json:"store_path"`
	FSType               string  `json:"fs_type"`
	DirMode              string  `json:"dir_mode"`
	FileMode             string  `json:"file_mode"`
	SharedWindowsMailbox bool    `json:"shared_windows_mailbox"`
	SharedRoleRegistry   bool    `json:"shared_role_registry"`
	V1MailboxPath        *string `json:"v1_mailbox_path"`
	CredentialSource     string  `json:"credential_source"`
	CredentialPath       *string `json:"credential_path"`
	Listen               Listen  `json:"listen"`
	BackupPath           *string `json:"backup_path"`
	CrossRealmPresence   string  `json:"cross_realm_presence"`
}

type Listen struct {
	Kind    string  `json:"kind"`
	Address *string `json:"address"`
}

type Check struct {
	Rule   string `json:"rule"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

type Violation struct {
	Rule   string `json:"rule"`
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

type Result struct {
	OK         bool        `json:"ok"`
	Checks     []Check     `json:"checks"`
	Violations []Violation `json:"violations"`
}

var (
	realmRe         = regexp.MustCompile(`^[a-z][a-z0-9-]{2,31}$`)
	posixAbsoluteRe = regexp.MustCompile(`^/[^/]`)
	windowsAbsRe    = regexp.MustCompile(`^[A-Za-z]:/`)
	mntDriveRe      = regexp.MustCompile(`^/mnt/[A-Za-z](/|$)`)
	modeRe          = regexp.MustCompile(`^0[0-7]{3}$`)
)

var allowedFS = map[string][]string{
	"wsl":     {"ext4"},
	"windows": {"ntfs", "refs"},
	"linux":   {"ext4", "xfs", "btrfs", "zfs"},
	"macos":   {"apfs"},
}

var forbiddenFS = map[string]bool{
	"9p": true, "drvfs": true, "cifs": true, "nfs": true, "smb": true,
}

func normalize(p string) string {
	return strings.ReplaceAll(p, `\`, "/")
}

func isPosixAbsolute(p string) bool {
	return posixAbsoluteRe.MatchString(p) && !strings.HasPrefix(p, "//")
}

func isWindowsAbsolute(p string) bool {
	return windowsAbsRe.MatchString(normalize(p))
}

func isWindowsShare(p string) bool {
	n := normalize(p)
	return strings.HasPrefix(n, "//")
}

func isWSLShare(p string) bool {
	n := strings.ToLower(normalize(p))
	return strings.HasPrefix(n, "//wsl$") || strings.HasPrefix(n, "//?/") || strings.Contains(n, "//wsl$")
}

func isMntDrive(p string) bool {
	return mntDriveRe.MatchString(normalize(p))
}

func hasV1Artifact(p string) bool {
	n := strings.ToLower(normalize(p))
	return strings.Contains(n, ".session-mailbox") ||
		strings.Contains(n, "owner.json") ||
		strings.Contains(n, "roleowners") ||
		strings.Contains(n, ".credentials.yaml")
}

func parseMode(s string) (uint32, bool) {
	if !modeRe.MatchString(s) {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 8, 32)
	if err != nil {
		return 0, false
	}
	return uint32(v), true
}

func validateShape(c Config) error {
	if !realmRe.MatchString(c.RealmID) {
		return fmt.Errorf("invalid realm_id")
	}
	if _, ok := allowedFS[c.Platform]; !ok {
		return fmt.Errorf("invalid platform")
	}
	if c.StorePath == "" || c.FSType == "" {
		return fmt.Errorf("store_path and fs_type are required")
	}
	okFS := false
	for _, f := range allowedFS[c.Platform] {
		if f == c.FSType {
			okFS = true
		}
	}
	if forbiddenFS[c.FSType] {
		okFS = true
	}
	if !okFS {
		return fmt.Errorf("invalid fs_type for platform")
	}
	if _, ok := parseMode(c.DirMode); !ok {
		return fmt.Errorf("invalid dir_mode")
	}
	if _, ok := parseMode(c.FileMode); !ok {
		return fmt.Errorf("invalid file_mode")
	}
	switch c.CredentialSource {
	case "none", "os-keystore", "file", "windows-dpapi", "windows-credentials-yaml":
	default:
		return fmt.Errorf("invalid credential_source")
	}
	switch c.Listen.Kind {
	case "unix", "pipe", "loopback", "public":
	default:
		return fmt.Errorf("invalid listen.kind")
	}
	switch c.CrossRealmPresence {
	case "none", "coarse", "full":
	default:
		return fmt.Errorf("invalid cross_realm_presence")
	}
	return nil
}

func add(checks *[]Check, violations *[]Violation, rule string, ok bool, detail string) {
	*checks = append(*checks, Check{Rule: rule, OK: ok, Detail: detail})
	if !ok {
		*violations = append(*violations, Violation{Rule: rule, Code: "E_POLICY", Detail: detail})
	}
}

func CheckConfig(c Config) (Result, error) {
	if err := validateShape(c); err != nil {
		return Result{}, err
	}
	checks := []Check{}
	violations := []Violation{}
	store := normalize(c.StorePath)
	backup := ""
	if c.BackupPath != nil {
		backup = normalize(*c.BackupPath)
	}
	credPath := ""
	if c.CredentialPath != nil {
		credPath = normalize(*c.CredentialPath)
	}
	platform := c.Platform

	// W1: store path/filesystem.
	{
		ok := true
		detail := "ok"
		if platform == "windows" {
			if !isWindowsAbsolute(store) {
				ok, detail = false, "Windows store must be an absolute local drive path"
			} else if isWindowsShare(store) {
				ok, detail = false, "Windows store must not be a UNC share"
			}
		} else {
			if !isPosixAbsolute(store) {
				ok, detail = false, "POSIX store must be an absolute path"
			} else if isMntDrive(store) {
				ok, detail = false, "store must not be under /mnt/<drive>"
			} else if isWSLShare(store) {
				ok, detail = false, "store must not be under //wsl$"
			}
		}
		if ok && forbiddenFS[c.FSType] {
			ok, detail = false, "forbidden filesystem type: "+c.FSType
		}
		if ok && platform == "wsl" && c.FSType != "ext4" {
			ok, detail = false, "WSL store must be ext4"
		}
		add(&checks, &violations, "W1", ok, detail)
	}

	// W2: no shared Windows mailbox / v1 artifact.
	{
		ok := true
		detail := "ok"
		if c.SharedWindowsMailbox {
			ok, detail = false, "shared_windows_mailbox must be false"
		} else if c.V1MailboxPath != nil {
			ok, detail = false, "v1 mailbox must not be configured as a shared v2 store"
		} else if hasV1Artifact(store) {
			ok, detail = false, "store path references a v1 mailbox/roster artifact"
		}
		add(&checks, &violations, "W2", ok, detail)
	}

	// W3: no Windows credentials outside Windows.
	{
		ok := true
		detail := "ok"
		if platform != "windows" {
			if c.CredentialSource == "windows-dpapi" || c.CredentialSource == "windows-credentials-yaml" {
				ok, detail = false, c.CredentialSource+" is a Windows credential source"
			} else if c.CredentialSource == "file" && credPath != "" &&
				(isMntDrive(credPath) || isWindowsAbsolute(credPath) || isWSLShare(credPath)) {
				ok, detail = false, "credential file must be POSIX-local, not a Windows path/share"
			}
		} else if c.CredentialSource == "windows-credentials-yaml" {
			ok, detail = false, "model .credentials.yaml is not an identity key store"
		}
		if ok && credPath != "" && hasV1Artifact(credPath) {
			ok, detail = false, "credential path references a v1 credential artifact"
		}
		add(&checks, &violations, "W3", ok, detail)
	}

	// W4: independent role namespace.
	add(&checks, &violations, "W4", !c.SharedRoleRegistry, "shared_role_registry must be false")

	// W5: listener exposure.
	{
		ok := true
		detail := "ok"
		allowed := []string{"unix", "loopback"}
		if platform == "windows" {
			allowed = []string{"pipe", "loopback"}
		}
		kindOK := false
		for _, a := range allowed {
			if c.Listen.Kind == a {
				kindOK = true
			}
		}
		if !kindOK {
			ok, detail = false, fmt.Sprintf("%s listener must be one of %s", platform, strings.Join(allowed, "/"))
		}
		addr := ""
		if c.Listen.Address != nil {
			addr = strings.ToLower(*c.Listen.Address)
		}
		if ok && (addr == "0.0.0.0" || addr == "::" || addr == "[::]" || strings.HasPrefix(addr, "0.0.0.0:")) {
			ok, detail = false, "wildcard/public listen address"
		}
		if ok && c.Listen.Kind == "loopback" && addr != "" {
			loop := strings.HasPrefix(addr, "127.0.0.1") || strings.HasPrefix(addr, "::1") || strings.HasPrefix(addr, "localhost")
			if !loop {
				ok, detail = false, "loopback listener must bind 127.0.0.1/::1/localhost"
			}
		}
		add(&checks, &violations, "W5", ok, detail)
	}

	// W6: presence exposure.
	add(&checks, &violations, "W6", c.CrossRealmPresence != "full", "cross_realm_presence must be none or coarse")

	// W7: backup path.
	{
		ok := true
		detail := "ok"
		if backup != "" {
			if platform == "windows" {
				if !isWindowsAbsolute(backup) || isWindowsShare(backup) {
					ok, detail = false, "Windows backup must be an absolute local drive path"
				}
			} else if !isPosixAbsolute(backup) || isMntDrive(backup) || isWSLShare(backup) {
				ok, detail = false, "backup must be POSIX-local, not /mnt or a Windows share"
			}
		}
		add(&checks, &violations, "W7", ok, detail)
	}

	// P1: modes.
	{
		dir, dirOK := parseMode(c.DirMode)
		file, fileOK := parseMode(c.FileMode)
		ok := dirOK && fileOK && (dir&0o077) == 0 && (dir&0o700) == 0o700 &&
			(file&0o077) == 0 && (file&0o600) == 0o600
		add(&checks, &violations, "P1", ok, fmt.Sprintf("dir_mode=%s, file_mode=%s", c.DirMode, c.FileMode))
	}

	// P2: realm id.
	add(&checks, &violations, "P2", realmRe.MatchString(c.RealmID), "realm_id grammar")

	return Result{OK: len(violations) == 0, Checks: checks, Violations: violations}, nil
}
