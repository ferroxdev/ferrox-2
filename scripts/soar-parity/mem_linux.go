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
	var segs []string
	var curDec string
	var curName string
	var curRss int64
	var curSize int64
	flush := func() {
		if curName != "" {
			segs = append(segs, fmt.Sprintf("%s(%s)=%d/%d", curName, curDec, curRss, curSize))
		}
		curRss, curSize = 0, 0
	}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if len(line) > 0 && line[0] >= '0' && line[0] <= '9' && strings.Contains(line, "-") {
			flush()
			fields := strings.Fields(line)
			curDec = fields[1]
			curName = "anon"
			if len(fields) >= 6 {
				curName = strings.Join(fields[5:], " ")
				if strings.HasPrefix(curName, "/") {
					curName = curName[strings.LastIndex(curName, "/")+1:]
				}
			}
			size, _ := strconv.ParseInt(fields[0][strings.Index(fields[0], "-")+1:], 16, 64)
			start, _ := strconv.ParseInt(fields[0][:strings.Index(fields[0], "-")], 16, 64)
			curSize = (size - start) / 1024
		} else if strings.HasPrefix(line, "Rss:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				v, _ := strconv.ParseInt(fields[1], 10, 64)
				byName[curName] += v
				curRss += v
			}
		}
	}
	flush()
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
	for _, seg := range segs {
		if strings.Contains(seg, "ferrox-app(") || strings.Contains(seg, "soar-parity(") {
			fmt.Fprintf(os.Stderr, "seg %s %s\n", name, seg)
		}
	}
}
