//go:build !linux

package main

func anonymousKiB(*process) (int64, bool) { return 0, false }
