//go:build !windows

package main

// showStartupError: elsewhere the error on stderr is enough.
func showStartupError(string) {}
