//go:build windows

package main

import (
	"os/exec"
	"time"
)

func childUsage(cmd *exec.Cmd) (time.Duration, int64) { return 0, 0 }
