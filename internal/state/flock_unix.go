//go:build !windows

package state

import (
	"os"

	"golang.org/x/sys/unix"
)

func acquireFileLock(f *os.File, nonBlocking bool) error {
	how := unix.LOCK_EX
	if nonBlocking {
		how |= unix.LOCK_NB
	}
	return unix.Flock(int(f.Fd()), how)
}

func releaseFileLock(f *os.File) error {
	return unix.Flock(int(f.Fd()), unix.LOCK_UN)
}
