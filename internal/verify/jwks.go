package verify

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const (
	jwksMaxAge      = 24 * time.Hour
	jwksMinRefetch  = 5 * time.Minute
	jwksFetchTimout = 10 * time.Second
)

// KeySource finds Entra's token-signing keys by key ID. sshd starts the
// verifier for every login attempt, so keys are cached in a file when a cache
// directory is configured; otherwise they're fetched each time.
type KeySource struct {
	URI      string
	CacheDir string
	Client   *http.Client
	Now      func() time.Time
}

type cachedJWKS struct {
	FetchedAt time.Time          `json:"fetched_at"`
	URI       string             `json:"uri"`
	Keys      jose.JSONWebKeySet `json:"keys"`
}

// Key returns the signing key with the given key ID.
func (s *KeySource) Key(ctx context.Context, kid string) (*jose.JSONWebKey, error) {
	now := s.now()
	cached, _ := s.readCache()
	if cached != nil && now.Sub(cached.FetchedAt) < jwksMaxAge {
		if k := find(&cached.Keys, kid); k != nil {
			return k, nil
		}
		// An unknown kid may mean Entra rolled its keys: refetch, but not
		// more than once every few minutes.
		if now.Sub(cached.FetchedAt) < jwksMinRefetch {
			return nil, fmt.Errorf("signing key %q not found", kid)
		}
	}
	set, err := s.fetch(ctx)
	if err != nil {
		if cached != nil {
			if k := find(&cached.Keys, kid); k != nil {
				return k, nil // stale cache beats no login while Entra is unreachable
			}
		}
		return nil, err
	}
	s.writeCache(&cachedJWKS{FetchedAt: now, URI: s.URI, Keys: *set})
	if k := find(set, kid); k != nil {
		return k, nil
	}
	return nil, fmt.Errorf("signing key %q not found", kid)
}

func find(set *jose.JSONWebKeySet, kid string) *jose.JSONWebKey {
	for _, k := range set.Key(kid) {
		if k.Use == "" || k.Use == "sig" {
			k := k
			return &k
		}
	}
	return nil
}

func (s *KeySource) fetch(ctx context.Context) (*jose.JSONWebKeySet, error) {
	ctx, cancel := context.WithTimeout(ctx, jwksFetchTimout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URI, nil)
	if err != nil {
		return nil, err
	}
	client := s.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch signing keys: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch signing keys: HTTP %d from %s", resp.StatusCode, s.URI)
	}
	var set jose.JSONWebKeySet
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&set); err != nil {
		return nil, fmt.Errorf("fetch signing keys: %w", err)
	}
	return &set, nil
}

func (s *KeySource) cachePath() string {
	if s.CacheDir == "" {
		return ""
	}
	return filepath.Join(s.CacheDir, "jwks.json")
}

func (s *KeySource) readCache() (*cachedJWKS, error) {
	p := s.cachePath()
	if p == "" {
		return nil, nil
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var c cachedJWKS
	if err := json.Unmarshal(data, &c); err != nil || c.URI != s.URI {
		return nil, fmt.Errorf("ignoring cache %s", p)
	}
	return &c, nil
}

// writeCache is best effort: a failure only means fetching again next time.
func (s *KeySource) writeCache(c *cachedJWKS) {
	p := s.cachePath()
	if p == "" {
		return
	}
	data, err := json.Marshal(c)
	if err != nil {
		return
	}
	tmp, err := os.CreateTemp(s.CacheDir, ".jwks-*")
	if err != nil {
		return
	}
	defer os.Remove(tmp.Name())
	_, werr := tmp.Write(data)
	if cerr := tmp.Close(); werr == nil && cerr == nil {
		_ = os.Rename(tmp.Name(), p)
	}
}

func (s *KeySource) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}
