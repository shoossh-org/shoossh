// Package session stores what step 1 (sign-in) hands to step 2 (API tokens).
package session

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Session is the saved state of a sign-in.
//
// Entra doesn't bind the refresh token to the key: anyone with a copy can get
// access tokens bound to a key of their own. So the file never holds it in
// plain text where it can be protected: on Windows it is encrypted with DPAPI
// for the current user. Elsewhere it is stored in plain text, protected only
// by the file's permissions.
type Session struct {
	TenantID      string `json:"tenant_id"`
	ClientID      string `json:"client_id"`
	Issuer        string `json:"issuer"`
	Scheme        string `json:"scheme"`
	TokenEndpoint string `json:"token_endpoint"`
	KeyThumbprint string `json:"key_thumbprint"`
	// APIScopes are the scopes last requested for the API, reused by
	// 'shoossh token' and 'shoossh ssh-cert' when none are given.
	APIScopes []string `json:"api_scopes,omitempty"`
	// RefreshToken is held in memory in plain text; Save and Load protect it.
	RefreshToken string `json:"-"`
	// Protection is how the refresh token is stored on disk, after the last
	// Load or Save: ProtectionDPAPI or ProtectionNone.
	Protection string    `json:"-"`
	IDToken    string    `json:"id_token"`
	Subject    string    `json:"sub"`
	Name       string    `json:"name,omitempty"`
	Username   string    `json:"preferred_username,omitempty"`
	SignedInAt time.Time `json:"signed_in_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// sessionFields is Session without its methods, for embedding in fileFormat.
type sessionFields Session

// fileFormat is the session file: the session's fields plus the refresh
// token, either in plain text or protected.
type fileFormat struct {
	*sessionFields
	RefreshToken           string `json:"refresh_token,omitempty"`
	RefreshTokenProtected  string `json:"refresh_token_protected,omitempty"`
	RefreshTokenProtection string `json:"refresh_token_protection,omitempty"`
}

// Load reads a session file, decrypting the refresh token with the
// platform's protector.
func Load(path string) (*Session, error) { return LoadWith(path, DefaultProtector()) }

// LoadWith reads a session file, decrypting the refresh token with p.
func LoadWith(path string, p Protector) (*Session, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s := &Session{}
	f := fileFormat{sessionFields: (*sessionFields)(s)}
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("session file %s: %w", path, err)
	}
	switch f.RefreshTokenProtection {
	case "", ProtectionNone:
		// Plain text: a session from before protection existed, or a
		// platform without it. Save protects it when it can.
		s.RefreshToken = f.RefreshToken
		s.Protection = ProtectionNone
	default:
		if f.RefreshTokenProtection != p.Name() {
			return nil, fmt.Errorf("%w (it is protected with %s)", ErrCantDecrypt, f.RefreshTokenProtection)
		}
		blob, err := base64.StdEncoding.DecodeString(f.RefreshTokenProtected)
		if err != nil {
			return nil, fmt.Errorf("session file %s: %w", path, err)
		}
		plain, err := p.Unprotect(blob)
		if err != nil {
			if !errors.Is(err, ErrCantDecrypt) {
				err = fmt.Errorf("%w: %v", ErrCantDecrypt, err)
			}
			return nil, err
		}
		s.RefreshToken = string(plain)
		s.Protection = f.RefreshTokenProtection
	}
	return s, nil
}

// Save writes the session atomically with owner-only permissions, protecting
// the refresh token with the platform's protector.
func (s *Session) Save(path string) error { return s.SaveWith(path, DefaultProtector()) }

// SaveWith writes the session, protecting the refresh token with p.
func (s *Session) SaveWith(path string, p Protector) error {
	s.UpdatedAt = time.Now().UTC()
	f := fileFormat{sessionFields: (*sessionFields)(s)}
	if p.Name() == ProtectionNone {
		f.RefreshToken = s.RefreshToken
	} else {
		blob, err := p.Protect([]byte(s.RefreshToken))
		if err != nil {
			return err
		}
		f.RefreshTokenProtected = base64.StdEncoding.EncodeToString(blob)
		f.RefreshTokenProtection = p.Name()
	}
	data, err := json.MarshalIndent(f, "", "  ")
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
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	s.Protection = p.Name()
	return nil
}
