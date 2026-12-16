//go:build windows

package main

import (
	"os/exec"
	"time"
)

// childUsage reports nothing on Windows: the parity pairings still run there,
// and the CPU and resident anonymous memory floors are gated on Linux, the only
// platform that reports both.
func childUsage(cmd *exec.Cmd) (time.Duration, int64) { return 0, 0 }
