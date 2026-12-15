//go:build !windows

package rik

import "os/exec"

func hideHelperWindow(_ *exec.Cmd) {}
