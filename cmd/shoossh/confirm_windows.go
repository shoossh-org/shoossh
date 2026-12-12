//go:build windows

package main

import (
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// MessageBoxTimeoutW is in user32 on every Windows since XP, though not
// documented; it's MessageBoxW with a time limit.
var procMessageBoxTimeout = windows.NewLazySystemDLL("user32.dll").NewProc("MessageBoxTimeoutW")

// idYes is MessageBox's answer for the Yes button.
const idYes = 6

// askUser shows a Yes/No message box, No by default so a stray Enter
// refuses, on top of other windows. No answer within timeout counts as no.
func askUser(title, text string, timeout time.Duration) (bool, error) {
	t, err := windows.UTF16PtrFromString(text)
	if err != nil {
		return false, err
	}
	c, err := windows.UTF16PtrFromString(title)
	if err != nil {
		return false, err
	}
	const style = windows.MB_YESNO | windows.MB_ICONWARNING | windows.MB_DEFBUTTON2 |
		windows.MB_TOPMOST | windows.MB_SETFOREGROUND
	if procMessageBoxTimeout.Find() != nil {
		ret, err := windows.MessageBox(0, t, c, style)
		return ret == idYes, err
	}
	ret, _, err := procMessageBoxTimeout.Call(0, uintptr(unsafe.Pointer(t)), uintptr(unsafe.Pointer(c)),
		uintptr(style), 0, uintptr(timeout.Milliseconds()))
	if ret == 0 {
		return false, err
	}
	return ret == idYes, nil // 32000 when it timed out
}
