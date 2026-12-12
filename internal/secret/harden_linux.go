//go:build linux

package secret

import "golang.org/x/sys/unix"

// HardenProcess marks the process non-dumpable: processes of the same user
// can no longer ptrace it or read /proc/<pid>/mem (root still can), and it
// writes no core dumps.
func HardenProcess() error { return unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) }
