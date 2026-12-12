// Package session stores what step 1 (sign-in) hands to step 2 (API tokens).
package session

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Session is the saved state of a sign-in.
//
// The refresh token is stored in plain text, protected only by file
// permissions. Entra doesn't bind it to the key: anyone with a copy can get
// access tokens bound to a key of their own. It must move into protected
// storage (DPAPI, or a TPM-sealed blob) before shoosh is used for real.
type Session struct {
	TenantID      string `json:"tenant_id"`
	ClientID      string `json:"client_id"`
	Issuer        string `json:"issuer"`
	Scheme        string `json:"scheme"`
	TokenEndpoint string `json:"token_endpoint"`
	KeyThumbprint string `json:"key_thumbprint"`
	// APIScopes are the scopes last requested for the API, reused by
	// 'shoosh token' and 'shoosh ssh-cert' when none are given.
	APIScopes    []string  `json:"api_scopes,omitempty"`
	RefreshToken string    `json:"refresh_token"`
	IDToken      string    `json:"id_token"`
	Subject      string    `json:"sub"`
	Name         string    `json:"name,omitempty"`
	Username     string    `json:"preferred_username,omitempty"`
	SignedInAt   time.Time `json:"signed_in_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// Load reads a session file.
func Load(path string) (*Session, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s Session
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("session file %s: %w", path, err)
	}
	return &s, nil
}

// Save writes the session atomically with owner-only permissions.
func (s *Session) Save(path string) error {
	s.UpdatedAt = time.Now().UTC()
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".session-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
