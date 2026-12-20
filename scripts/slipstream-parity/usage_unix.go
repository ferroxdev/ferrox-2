//go:build !windows

package main

import (
	"os/exec"
	"runtime"
	"syscall"
	"time"
)

func childUsage(cmd *exec.Cmd) (time.Duration, int64) {
	if cmd.ProcessState == nil {
		return 0, 0
	}
	usage, ok := cmd.ProcessState.SysUsage().(*syscall.Rusage)
	if !ok || usage == nil {
		return 0, 0
	}
	cpu := time.Duration(usage.Utime.Nano() + usage.Stime.Nano())
	rss := usage.Maxrss
	if runtime.GOOS == "darwin" {
		rss /= 1024
	}
	return cpu, rss
}

func childSplit(cmd *exec.Cmd) (time.Duration, time.Duration) {
	if cmd.ProcessState == nil {
		return 0, 0
	}
	usage, ok := cmd.ProcessState.SysUsage().(*syscall.Rusage)
	if !ok || usage == nil {
		return 0, 0
	}
	return time.Duration(usage.Utime.Nano()), time.Duration(usage.Stime.Nano())
}
