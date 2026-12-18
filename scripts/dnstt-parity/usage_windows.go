//go:build windows

package main

import (
	"os/exec"
	"time"
)

func childUsage(*exec.Cmd) (time.Duration, int64) { return 0, 0 }
