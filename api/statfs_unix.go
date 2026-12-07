//go:build linux || darwin

package main

import "syscall"

// freeBytes returns the space available to unprivileged users on path's filesystem.
func freeBytes(path string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), nil
}
