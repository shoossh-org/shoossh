//go:build windows

package agent

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	sshagent "golang.org/x/crypto/ssh/agent"
	"golang.org/x/sys/windows"
)

// Pageant support: PuTTY, WinSCP and other PuTTY-based programs don't use
// OpenSSH's agent pipe; they ask Pageant. PuTTY 0.75 and later (and 0.78
// is needed for certificates anyway) first try Pageant's named pipe, which
// PageantPipeNames computes and Listen serves: an access list, and PuTTY
// checks the pipe is owned by the user before using it.
//
// Older clients find Pageant through a hidden window, class and title
// "Pageant", and send each request as WM_COPYDATA naming a file mapping
// that holds it. ServePageantWindow answers that, but only on request:
// any program on the desktop can make a window with that name first, and
// the client can't tell who answered.

// ErrPageantRunning means a real Pageant already has the window.
var ErrPageantRunning = errors.New("Pageant is already running, so PuTTY will use it rather than shoossh")

const (
	pageantName      = "Pageant"
	agentCopyDataID  = 0x804e50ba // AGENT_COPYDATA_ID
	wmCopyData       = 0x004a
	wmClose          = 0x0010
	wmDestroy        = 0x0002
	fileMapAllAccess = 0xf001f
	errClassExists   = 1410 // ERROR_CLASS_ALREADY_EXISTS
)

var (
	user32               = windows.NewLazySystemDLL("user32.dll")
	kernel32             = windows.NewLazySystemDLL("kernel32.dll")
	procRegisterClassExW = user32.NewProc("RegisterClassExW")
	procCreateWindowExW  = user32.NewProc("CreateWindowExW")
	procDefWindowProcW   = user32.NewProc("DefWindowProcW")
	procGetMessageW      = user32.NewProc("GetMessageW")
	procTranslateMessage = user32.NewProc("TranslateMessage")
	procDispatchMessageW = user32.NewProc("DispatchMessageW")
	procPostMessageW     = user32.NewProc("PostMessageW")
	procDestroyWindow    = user32.NewProc("DestroyWindow")
	procFindWindowW      = user32.NewProc("FindWindowW")
	procPostQuitMessage  = user32.NewProc("PostQuitMessage")
	procOpenFileMappingW = kernel32.NewProc("OpenFileMappingW")
)

type wndClassEx struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   windows.Handle
	Icon       windows.Handle
	Cursor     windows.Handle
	Background windows.Handle
	MenuName   *uint16
	ClassName  *uint16
	IconSm     windows.Handle
}

type winMsg struct {
	Hwnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      struct{ X, Y int32 }
	Private uint32
}

type copyDataStruct struct {
	DwData uintptr
	CbData uint32
	LpData uintptr
}

// pageantAgent is the agent the window answers for; one per process.
var pageantAgent atomic.Pointer[sshagent.Agent]

var (
	wndProcOnce sync.Once
	wndProc     uintptr
)

// ServePageantWindow answers Pageant's window interface for a until ctx
// is cancelled. It returns ErrPageantRunning at once if a real Pageant
// is running.
func ServePageantWindow(ctx context.Context, a sshagent.Agent) error {
	name, _ := windows.UTF16PtrFromString(pageantName)
	if h, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(name))); h != 0 {
		return ErrPageantRunning
	}
	pageantAgent.Store(&a)
	wndProcOnce.Do(func() { wndProc = windows.NewCallback(pageantWndProc) })

	ready := make(chan error, 1)
	done := make(chan struct{})
	var hwnd uintptr
	go func() {
		// A window belongs to the thread that made it, and only that
		// thread's message loop receives its messages.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer close(done)
		var inst windows.Handle
		_ = windows.GetModuleHandleEx(0, nil, &inst)
		wc := wndClassEx{WndProc: wndProc, Instance: inst, ClassName: name}
		wc.Size = uint32(unsafe.Sizeof(wc))
		if r, _, err := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 && !errors.Is(err, windows.Errno(errClassExists)) {
			ready <- fmt.Errorf("register Pageant window class: %w", err)
			return
		}
		// A hidden top-level window: PuTTY's FindWindow doesn't see
		// message-only windows.
		h, _, err := procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(name)),
			0, 0, 0, 0, 0, 0, 0, uintptr(inst), 0)
		if h == 0 {
			ready <- fmt.Errorf("create Pageant window: %w", err)
			return
		}
		hwnd = h
		ready <- nil
		var m winMsg
		for {
			r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
			if int32(r) <= 0 {
				return
			}
			procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
			procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
		}
	}()
	if err := <-ready; err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		procPostMessageW.Call(hwnd, wmClose, 0, 0)
		<-done
	case <-done:
	}
	return nil
}

func pageantWndProc(hwnd, msg, wparam, lparam uintptr) uintptr {
	switch msg {
	case wmCopyData:
		if answerCopyData(lparam) {
			return 1
		}
		return 0
	case wmClose:
		procDestroyWindow.Call(hwnd)
		return 0
	case wmDestroy:
		procPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, msg, wparam, lparam)
	return r
}

// answerCopyData handles one request: lparam points to a COPYDATASTRUCT
// naming the client's file mapping.
func answerCopyData(lparam uintptr) bool {
	ap := pageantAgent.Load()
	if ap == nil || lparam == 0 {
		return false
	}
	cds := (*copyDataStruct)(foreign(lparam))
	if cds.DwData != agentCopyDataID || cds.CbData == 0 || cds.CbData > 256 || cds.LpData == 0 {
		return false
	}
	raw := unsafe.Slice((*byte)(foreign(cds.LpData)), cds.CbData)
	end := bytes.IndexByte(raw, 0)
	if end <= 0 {
		return false
	}
	for _, c := range raw[:end] {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	mapName, err := windows.UTF16PtrFromString(string(raw[:end]))
	if err != nil {
		return false
	}
	h, _, _ := procOpenFileMappingW.Call(fileMapAllAccess, 0, uintptr(unsafe.Pointer(mapName)))
	if h == 0 {
		return false
	}
	mapping := windows.Handle(h)
	defer windows.CloseHandle(mapping)
	if !ownedByMe(mapping) {
		return false
	}
	view, err := windows.MapViewOfFile(mapping, windows.FILE_MAP_READ|windows.FILE_MAP_WRITE, 0, 0, 0)
	if err != nil {
		return false
	}
	defer windows.UnmapViewOfFile(view)
	var mbi windows.MemoryBasicInformation
	if err := windows.VirtualQuery(view, &mbi, unsafe.Sizeof(mbi)); err != nil || mbi.RegionSize < 5 {
		return false
	}
	buf := unsafe.Slice((*byte)(foreign(view)), mbi.RegionSize)
	n := binary.BigEndian.Uint32(buf)
	if uint64(n) > uint64(len(buf)-4) || n == 0 {
		return false
	}
	req := append([]byte(nil), buf[:4+n]...)
	reply := serveOne(*ap, req)
	if len(reply) > len(buf) {
		reply = []byte{0, 0, 0, 1, 5} // SSH_AGENT_FAILURE: the reply wouldn't fit
	}
	copy(buf, reply)
	return true
}

// ownedByMe reports whether the mapping's owner is the current user (or the
// user's default owner, such as Administrators when elevated): Pageant's
// own check, so another user's program can't use this user's agent.
func ownedByMe(h windows.Handle) bool {
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return false
	}
	token := windows.GetCurrentProcessToken()
	if user, err := token.GetTokenUser(); err == nil && windows.EqualSid(owner, user.User.Sid) {
		return true
	}
	var n uint32
	_ = windows.GetTokenInformation(token, windows.TokenOwner, nil, 0, &n)
	if n == 0 {
		return false
	}
	b := make([]byte, n)
	if err := windows.GetTokenInformation(token, windows.TokenOwner, &b[0], n, &n); err != nil {
		return false
	}
	def := (*struct{ Owner *windows.SID })(unsafe.Pointer(&b[0])).Owner
	return def != nil && windows.EqualSid(owner, def)
}

// foreign turns an address Windows handed over (a message parameter, a
// mapped view) into a pointer. The memory isn't Go's, so the garbage
// collector neither moves nor frees it.
func foreign(u uintptr) unsafe.Pointer { return *(*unsafe.Pointer)(unsafe.Pointer(&u)) }

var (
	secur32           = windows.NewLazySystemDLL("secur32.dll")
	advapi32          = windows.NewLazySystemDLL("advapi32.dll")
	crypt32           = windows.NewLazySystemDLL("crypt32.dll")
	procGetUserNameW  = advapi32.NewProc("GetUserNameW")
	procCryptProtect  = crypt32.NewProc("CryptProtectMemory")
	cryptCrossProcess = uintptr(1) // CRYPTPROTECTMEMORY_CROSS_PROCESS
)

// PageantPipeNames returns the named pipes PuTTY looks for Pageant at:
// \\.\pipe\pageant.<user>.<suffix>. PuTTY's user name is the account's
// user principal name up to the @ where Windows has one, else the local
// user name; both are returned, as which applies depends on the account.
func PageantPipeNames() ([]string, error) {
	suffix, err := pageantSuffix()
	if err != nil {
		return nil, err
	}
	var names []string
	for _, u := range pageantUserNames() {
		n := `\\.\pipe\pageant.` + u + "." + suffix
		if !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return nil, errors.New("no user name for Pageant's pipe")
	}
	return names, nil
}

func pageantUserNames() []string {
	var out []string
	// The user principal name, cut at the @, as PuTTY's get_username.
	n := uint32(256)
	b := make([]uint16, n)
	if err := windows.GetUserNameEx(windows.NameUserPrincipal, &b[0], &n); err == nil {
		u := windows.UTF16ToString(b)
		if i := strings.IndexByte(u, '@'); i >= 0 {
			u = u[:i]
		}
		if u != "" {
			out = append(out, u)
		}
	}
	n = 257
	b = make([]uint16, n)
	if r, _, _ := procGetUserNameW.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&n))); r != 0 {
		if u := windows.UTF16ToString(b); u != "" {
			out = append(out, u)
		}
	}
	return out
}

// pageantSuffix is PuTTY's capi_obfuscate_string("Pageant"): the string,
// NUL-terminated and zero-padded to CryptProtectMemory's block size,
// encrypted with the per-user cross-process key, then SHA-256 over it as
// an SSH string (a 4-byte length first), in lower-case hex. Only the same
// user's processes get the same answer.
func pageantSuffix() (string, error) {
	return obfuscate("Pageant", func(b []byte) error {
		r, _, err := procCryptProtect.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), cryptCrossProcess)
		if r == 0 {
			return fmt.Errorf("CryptProtectMemory: %w", err)
		}
		return nil
	})
}
