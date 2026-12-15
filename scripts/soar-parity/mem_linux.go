//go:build linux

package main

import (
	"bufio"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

func printMem(name string, p *process) {
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return
	}
	f, err := os.Open(fmt.Sprintf("/proc/%d/smaps", p.cmd.Process.Pid))
	if err != nil {
		return
	}
	defer f.Close()
	byName := map[string]int64{}
	var last string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.Contains(line, "-") && strings.Contains(line, " ") && !strings.HasPrefix(line, "Rss:") && !strings.HasPrefix(line, "Pss:") && len(line) > 20 && line[0] >= '0' && line[0] <= '9' {
			fields := strings.Fields(line)
			last = "anon"
			if len(fields) >= 6 {
				last = strings.Join(fields[5:], " ")
				if strings.HasPrefix(last, "/") {
					last = last[strings.LastIndex(last, "/")+1:]
				}
			}
		} else if strings.HasPrefix(line, "Rss:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				v, _ := strconv.ParseInt(fields[1], 10, 64)
				byName[last] += v
			}
		}
	}
	type kv struct {
		k string
		v int64
	}
	var all []kv
	var total int64
	for k, v := range byName {
		if v > 0 {
			all = append(all, kv{k, v})
			total += v
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].v > all[j].v })
	var parts []string
	for i, e := range all {
		if i == 8 {
			break
		}
		parts = append(parts, fmt.Sprintf("%s=%d", e.k, e.v))
	}
	fmt.Fprintf(os.Stderr, "mem %s total=%d: %s\n", name, total, strings.Join(parts, " "))
}
