//go:build windows

package secret

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	crypt32                  = windows.NewLazySystemDLL("crypt32.dll")
	procCryptProtectMemory   = crypt32.NewProc("CryptProtectMemory")
	procCryptUnprotectMemory = crypt32.NewProc("CryptUnprotectMemory")
)

const (
	blockSize   = 16 // CRYPTPROTECTMEMORY_BLOCK_SIZE
	sameProcess = 0  // CRYPTPROTECTMEMORY_SAME_PROCESS: only this process can decrypt
)

// padded rounds n up to a whole number of CryptProtectMemory blocks.
func padded(n int) int { return max(blockSize, (n+blockSize-1)/blockSize*blockSize) }

func protect(b []byte) error   { return call(procCryptProtectMemory, "CryptProtectMemory", b) }
func unprotect(b []byte) error { return call(procCryptUnprotectMemory, "CryptUnprotectMemory", b) }

func call(p *windows.LazyProc, name string, b []byte) error {
	if err := p.Find(); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	r, _, err := p.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), sameProcess)
	if r == 0 {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// HardenProcess does nothing on Windows: a process can't stop others of the
// same user from opening it, since its owner may always change its DACL.
// CryptProtectMemory covers dumps and the page file.
func HardenProcess() error { return nil }
