//go:build windows

package main

import (
	"sync"
	"sync/atomic"
	"unsafe"

	"fyne.io/systray"
	"golang.org/x/sys/windows"
)

// The tray library can't draw a menu item in bold, but Windows draws a
// menu's default item in bold. Just before the menu opens, Windows sends
// its owner, the library's hidden window, WM_INITMENUPOPUP: shoossh
// subclasses that window to set the default item then. The library resets
// an item's state whenever it changes it, so it's set again each time.

var (
	procSetMenuDefaultItem       = user32.NewProc("SetMenuDefaultItem")
	procGetWindowLongPtrW        = user32.NewProc("GetWindowLongPtrW")
	procSetWindowLongPtrW        = user32.NewProc("SetWindowLongPtrW")
	procCallWindowProcW          = user32.NewProc("CallWindowProcW")
	procFindWindowExW            = user32.NewProc("FindWindowExW")
	procGetWindowThreadProcessId = user32.NewProc("GetWindowThreadProcessId")
)

const (
	wmInitMenuPopup = 0x0117
	gwlpWndProc     = ^uintptr(3) // GWLP_WNDPROC, -4
	noDefaultItem   = 0xFFFFFFFF  // SetMenuDefaultItem's -1: no default item
)

var (
	// menuBoldID is the ID of the tray menu item to draw in bold, or 0.
	menuBoldID atomic.Uint32

	menuHookMu   sync.Mutex
	menuHooked   bool
	menuOldProc  atomic.Uintptr
	menuProcCall = windows.NewCallback(trayMenuProc)
)

// setMenuBold draws item in bold, or not.
func setMenuBold(item *systray.MenuItem, bold bool) {
	id := menuItemID(item)
	if id == 0 {
		return
	}
	if bold {
		menuBoldID.Store(id)
	} else {
		menuBoldID.CompareAndSwap(id, 0)
	}
	hookTrayMenu()
}

// hookTrayMenu subclasses the tray library's window, once it can find it.
func hookTrayMenu() {
	menuHookMu.Lock()
	defer menuHookMu.Unlock()
	if menuHooked {
		return
	}
	hwnd := trayWindow()
	if hwnd == 0 {
		return
	}
	old, _, _ := procGetWindowLongPtrW.Call(hwnd, gwlpWndProc)
	if old == 0 {
		return
	}
	// Stored first: trayMenuProc can be called as soon as it's in place.
	menuOldProc.Store(old)
	if r, _, _ := procSetWindowLongPtrW.Call(hwnd, gwlpWndProc, menuProcCall); r == 0 {
		return
	}
	menuHooked = true
}

// trayWindow finds this process's window of the tray library's class,
// "SystrayClass".
func trayWindow() uintptr {
	class, _ := windows.UTF16PtrFromString("SystrayClass")
	me := windows.GetCurrentProcessId()
	var hwnd uintptr
	for {
		hwnd, _, _ = procFindWindowExW.Call(0, hwnd, uintptr(unsafe.Pointer(class)), 0)
		if hwnd == 0 {
			return 0
		}
		var pid uint32
		procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
		if pid == me {
			return hwnd
		}
	}
}

func trayMenuProc(hwnd, msg, wparam, lparam uintptr) uintptr {
	// The high word of lparam is set for the window menu, not ours.
	if msg == wmInitMenuPopup && lparam>>16&0xffff == 0 {
		item := uintptr(noDefaultItem)
		if id := menuBoldID.Load(); id != 0 {
			item = uintptr(id)
		}
		// On a submenu without the item this fails, which is fine.
		procSetMenuDefaultItem.Call(wparam, item, 0)
	}
	r, _, _ := procCallWindowProcW.Call(menuOldProc.Load(), hwnd, msg, wparam, lparam)
	return r
}
