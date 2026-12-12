//go:build !linux && !windows

package secret

// HardenProcess does nothing on this platform.
func HardenProcess() error { return nil }
