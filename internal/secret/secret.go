// Package secret holds a secret in memory, protected as far as the platform
// allows. shoossh keeps its refresh token here and nowhere else.
//
// On Windows the bytes are encrypted with CryptProtectMemory except while
// in use, so a crash dump, the page file or hiberfil.sys don't hold them in
// the clear. On Linux, HardenProcess marks the process non-dumpable, so
// other processes of the same user (root aside) can't read its memory and
// it writes no core dumps.
package secret

import "sync"

// Box holds one secret. The zero value is empty.
type Box struct {
	mu   sync.Mutex
	data []byte // protected form, padded on Windows
	n    int    // length of the secret
}

// New returns a Box holding a copy of b.
func New(b []byte) (*Box, error) {
	data := make([]byte, padded(len(b)))
	copy(data, b)
	if err := protect(data); err != nil {
		clear(data)
		return nil, err
	}
	return &Box{data: data, n: len(b)}, nil
}

// Open returns a copy of the secret. Clear it as soon as it has been used.
func (b *Box) Open() ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.data == nil {
		return nil, nil
	}
	work := make([]byte, len(b.data))
	copy(work, b.data)
	if err := unprotect(work); err != nil {
		clear(work)
		return nil, err
	}
	out := work[:b.n:b.n]
	clear(work[b.n:])
	return out, nil
}

// Destroy wipes the secret.
func (b *Box) Destroy() {
	b.mu.Lock()
	defer b.mu.Unlock()
	clear(b.data)
	b.data, b.n = nil, 0
}
