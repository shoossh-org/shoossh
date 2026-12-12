//go:build !windows

package session

// ProtectionDPAPI names Windows DPAPI protection. A session protected with it
// can't be read on this platform.
const ProtectionDPAPI = "dpapi"

// DefaultProtector stores the refresh token in plain text: there is no DPAPI
// here. The session file is still readable only by its owner.
func DefaultProtector() Protector { return plain{} }

type plain struct{}

func (plain) Name() string                       { return ProtectionNone }
func (plain) Protect(p []byte) ([]byte, error)   { return p, nil }
func (plain) Unprotect(c []byte) ([]byte, error) { return c, nil }
