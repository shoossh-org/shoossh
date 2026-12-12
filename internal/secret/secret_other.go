//go:build !windows

package secret

func padded(n int) int       { return n }
func protect([]byte) error   { return nil }
func unprotect([]byte) error { return nil }
