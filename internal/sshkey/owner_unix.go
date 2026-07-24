//go:build unix

package sshkey

import (
	"os"
	"syscall"
)

// fileOwner returns the uid of a FileInfo via the syscall Stat_t (linux/darwin).
func fileOwner(info os.FileInfo) (int, bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(stat.Uid), true
}
