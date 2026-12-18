//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func anonymousKiB(p *process) (int64, bool) {
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return 0, false
	}
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(p.cmd.Process.Pid), "status"))
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if rest, ok := strings.CutPrefix(line, "RssAnon:"); ok {
			fields := strings.Fields(rest)
			if len(fields) > 0 {
				if value, err := strconv.ParseInt(fields[0], 10, 64); err == nil {
					return value, true
				}
			}
		}
	}
	return 0, false
}
