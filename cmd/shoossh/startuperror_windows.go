//go:build windows

package main

import "golang.org/x/sys/windows"

// showStartupError tells the person why the tray didn't start. The tray is
// a GUI program, so an error on stderr would go nowhere.
func showStartupError(msg string) {
	const mbOK, mbIconError, mbSetForeground = 0x0, 0x10, 0x10000
	text, _ := windows.UTF16PtrFromString(msg + "\n\nThe log, tray.log, is in %APPDATA%\\shoossh, unless SHOOSSH_DIR names another folder.")
	title, _ := windows.UTF16PtrFromString("shoossh didn't start")
	_, _ = windows.MessageBox(0, text, title, mbOK|mbIconError|mbSetForeground)
}
