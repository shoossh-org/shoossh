package entra

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/shoossh-org/shoossh/internal/dpop"
)

// APIToken is an access token for an API, bound to the key.
type APIToken struct {
	AccessToken string    `json:"access_token"`
	TokenType   string    `json:"token_type"`
	Scope       string    `json:"scope,omitempty"`
	ExpiresAt   time.Time `json:"expires_at"`
	// RefreshToken is the replacement refresh token, if Entra rotated it.
	RefreshToken string  `json:"-"`
	Binding      Binding `json:"binding"`
}

// TokenError is an OAuth error response from the token endpoint.
type TokenError struct {
	Status      int
	Code        string `json:"error"`
	Description string `json:"error_description"`
	Codes       []int  `json:"error_codes"`
}

func (e *TokenError) Error() string {
	desc := e.Description
	// Entra appends trace and correlation IDs, sometimes on new lines.
	for _, sep := range []string{"\r\n", "\n", " Trace ID:"} {
		if i := strings.Index(desc, sep); i >= 0 {
			desc = desc[:i]
		}
	}
	if e.Code == "" {
		return fmt.Sprintf("token endpoint returned HTTP %d", e.Status)
	}
	return fmt.Sprintf("token endpoint: %s: %s", e.Code, desc)
}

// RequestAPIToken uses a refresh token to get a bound access token for an API
// (step 2). scopes are the API's scopes, such as
// "api://<api-app-id>/ssh.login", and must be granted to the app registration.
//
// Entra refresh tokens are valid for any resource the app may call, so
// requesting a different API's scope with the refresh token is how a public
// client exchanges its sign-in for an API token. (RFC 8693 token exchange and
// on-behalf-of need a confidential client.)
//
// The returned token's type and cnf claim are checked against the key. If
// Entra issued an unbound token, the token is still returned, together with an
// *ErrNotBound error, so callers can report it.
func RequestAPIToken(ctx context.Context, cfg Config, prover *dpop.Prover, tokenEndpoint, refreshToken string, scopes []string) (*APIToken, error) {
	if len(scopes) == 0 {
		return nil, errors.New("no API scope given")
	}
	scheme := cfg.scheme()

	form := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {cfg.ClientID},
		"refresh_token": {refreshToken},
		"scope":         {strings.Join(append(slices.Clone(scopes), "offline_access"), " ")},
	}

	var client *http.Client
	switch scheme {
	case SchemeDPoP:
		t := &dpop.Transport{Base: cfg.baseTransport(), Prover: prover}
		if err := t.SetTokenEndpoint(tokenEndpoint); err != nil {
			return nil, err
		}
		client = t.Client()
	case SchemeSHR:
		form.Set("token_type", "pop")
		form.Set("req_cnf", reqCnf(prover.Thumbprint()))
		client = &http.Client{
			Transport: cfg.baseTransport(),
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return dpop.ErrEndpointRedirect
			},
		}
	default:
		return nil, fmt.Errorf("unknown scheme %q", scheme)
	}

	body := form.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		te := &TokenError{Status: resp.StatusCode}
		_ = json.Unmarshal(data, te)
		return nil, te
	}

	var tr struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int64  `json:"expires_in"`
		Scope        string `json:"scope"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(data, &tr); err != nil {
		return nil, fmt.Errorf("token response: %w", err)
	}
	if tr.AccessToken == "" {
		return nil, errors.New("token response has no access_token")
	}
	tok := &APIToken{
		AccessToken:  tr.AccessToken,
		TokenType:    tr.TokenType,
		Scope:        tr.Scope,
		ExpiresAt:    expiry(tr.ExpiresIn),
		RefreshToken: tr.RefreshToken,
	}
	tok.Binding, err = checkBinding(scheme, tr.AccessToken, tr.TokenType, prover.Thumbprint())
	return tok, err
}

func equalFold(a, b string) bool { return strings.EqualFold(a, b) }
