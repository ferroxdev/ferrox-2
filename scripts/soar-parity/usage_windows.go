//go:build windows

package main

import (
	"os/exec"
	"time"
)

// childUsage reports nothing on Windows: the parity pairings still run there,
// and the CPU and RSS floors are gated on Linux, the only platform whose
// rusage reports both in units this harness normalises.
func childUsage(cmd *exec.Cmd) (time.Duration, int64) { return 0, 0 }
