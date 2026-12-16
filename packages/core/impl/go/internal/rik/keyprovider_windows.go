//go:build windows

package rik

import (
	"os/exec"
	"syscall"
)

const createNoWindow = 0x08000000

func hideHelperWindow(command *exec.Cmd) {
	command.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: createNoWindow,
	}
}
