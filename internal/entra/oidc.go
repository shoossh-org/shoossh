package entra

import (
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// The OpenID Connect pieces of the sign-in: discovery, the authorization
// code exchange and the ID token's checks. They make the same checks the
// zitadel/oidc client made, written here to keep shoossh's dependencies
// few.

// maxResponse caps what's read from Entra: discovery documents, key sets
// and token responses are a few kilobytes.
const maxResponse = 1 << 20

// idTokenLeeway allows for clock skew between this computer and Entra.
const idTokenLeeway = time.Minute

// idTokenAlgs are the signature algorithms accepted for ID tokens, if the
// discovery document offers them: asymmetric only, never "none" or HMAC.
var idTokenAlgs = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512,
	jose.ES256, jose.ES384, jose.ES512,
}

// provider is what discovery says about the issuer.
type provider struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	JWKSURI               string   `json:"jwks_uri"`
	IDTokenAlgs           []string `json:"id_token_signing_alg_values_supported"`
}

// discover reads the issuer's OpenID configuration. The document must name
// the issuer exactly, and its endpoints must be on the issuer's own scheme
// and host, so a tampered document can't send the sign-in elsewhere.
func discover(ctx context.Context, client *http.Client, issuer string) (*provider, error) {
	var p provider
	if err := getJSON(ctx, client, strings.TrimSuffix(issuer, "/")+"/.well-known/openid-configuration", &p); err != nil {
		return nil, err
	}
	if p.Issuer != issuer {
		return nil, fmt.Errorf("the discovery document is for issuer %q, not %q", p.Issuer, issuer)
	}
	iu, err := url.Parse(issuer)
	if err != nil {
		return nil, err
	}
	for name, e := range map[string]string{"authorization_endpoint": p.AuthorizationEndpoint, "token_endpoint": p.TokenEndpoint, "jwks_uri": p.JWKSURI} {
		u, err := url.Parse(e)
		if err != nil || e == "" || u.Scheme != iu.Scheme || u.Host != iu.Host {
			return nil, fmt.Errorf("the discovery document's %s %q isn't on %s://%s", name, e, iu.Scheme, iu.Host)
		}
	}
	return &p, nil
}

// signingAlgs are the algorithms both the issuer and shoossh accept for
// ID tokens; RS256, OpenID Connect's default, if the issuer says nothing.
func (p *provider) signingAlgs() []jose.SignatureAlgorithm {
	if len(p.IDTokenAlgs) == 0 {
		return []jose.SignatureAlgorithm{jose.RS256}
	}
	var algs []jose.SignatureAlgorithm
	for _, a := range idTokenAlgs {
		if slices.Contains(p.IDTokenAlgs, string(a)) {
			algs = append(algs, a)
		}
	}
	return algs
}

// authURL is the address of the sign-in page, with the request's
// parameters.
func (p *provider) authURL(params url.Values) (string, error) {
	u, err := url.Parse(p.AuthorizationEndpoint)
	if err != nil {
		return "", err
	}
	q := u.Query()
	for k, v := range params {
		q[k] = v
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// tokenResponse is the token endpoint's answer.
type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	Scope        string `json:"scope"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
}

// postToken sends a form to the token endpoint. An OAuth error comes back
// as a *TokenError.
func postToken(ctx context.Context, client *http.Client, endpoint string, form url.Values) (*tokenResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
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
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		te := &TokenError{Status: resp.StatusCode}
		_ = json.Unmarshal(data, te)
		return nil, te
	}
	var tr tokenResponse
	if err := json.Unmarshal(data, &tr); err != nil {
		return nil, fmt.Errorf("token response: %w", err)
	}
	return &tr, nil
}

// IDClaims are the ID token's claims shoossh uses.
type IDClaims struct {
	Subject           string `json:"sub"`
	Name              string `json:"name"`
	PreferredUsername string `json:"preferred_username"`
	TenantID          string `json:"tid"`
	ObjectID          string `json:"oid"`
}

// idTokenExtra are the claims checked beyond the registered ones.
type idTokenExtra struct {
	Nonce           string `json:"nonce"`
	AuthorizedParty string `json:"azp"`
	AccessTokenHash string `json:"at_hash"`
}

// verifyIDToken checks the ID token from the code exchange: signed by one
// of the issuer's keys with an accepted algorithm; issued by the issuer,
// for this client (and, with several audiences, authorised for it); not
// expired nor issued in the future; with a subject; carrying this
// sign-in's nonce; and, if it has at_hash, matching the access token.
func verifyIDToken(ctx context.Context, client *http.Client, p *provider, clientID, nonce, raw, accessToken string, now time.Time) (*IDClaims, error) {
	algs := p.signingAlgs()
	if len(algs) == 0 {
		return nil, fmt.Errorf("the issuer offers no ID token algorithm shoossh accepts (it offers %v)", p.IDTokenAlgs)
	}
	tok, err := jwt.ParseSigned(raw, algs)
	if err != nil {
		return nil, fmt.Errorf("ID token: %w", err)
	}
	if len(tok.Headers) != 1 {
		return nil, errors.New("ID token: want exactly one signature")
	}
	h := tok.Headers[0]
	var set jose.JSONWebKeySet
	if err := getJSON(ctx, client, p.JWKSURI, &set); err != nil {
		return nil, fmt.Errorf("the issuer's keys: %w", err)
	}
	keys := set.Key(h.KeyID)
	if h.KeyID == "" || len(keys) == 0 {
		return nil, fmt.Errorf("ID token: signed with key %q, which the issuer doesn't list", h.KeyID)
	}
	var std jwt.Claims
	var extra idTokenExtra
	var claims IDClaims
	verr := errors.New("no signing key with that ID")
	for _, k := range keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if verr = tok.Claims(k.Key, &std, &extra, &claims); verr == nil {
			break
		}
	}
	if verr != nil {
		return nil, fmt.Errorf("ID token signature: %w", verr)
	}
	if err := std.ValidateWithLeeway(jwt.Expected{Issuer: p.Issuer, AnyAudience: jwt.Audience{clientID}, Time: now}, idTokenLeeway); err != nil {
		return nil, fmt.Errorf("ID token: %w", err)
	}
	if std.Expiry == nil || std.IssuedAt == nil {
		return nil, errors.New("ID token: no exp or iat")
	}
	if std.Subject == "" {
		return nil, errors.New("ID token: no subject")
	}
	if len(std.Audience) > 1 && extra.AuthorizedParty == "" {
		return nil, errors.New("ID token: several audiences but no azp")
	}
	if extra.AuthorizedParty != "" && extra.AuthorizedParty != clientID {
		return nil, fmt.Errorf("ID token: issued to %q, not this client", extra.AuthorizedParty)
	}
	if extra.Nonce != nonce {
		return nil, errors.New("ID token: the nonce doesn't match this sign-in")
	}
	if extra.AccessTokenHash != "" {
		want, err := tokenHash(accessToken, jose.SignatureAlgorithm(h.Algorithm))
		if err != nil || want != extra.AccessTokenHash {
			return nil, errors.New("ID token: at_hash doesn't match the access token")
		}
	}
	return &claims, nil
}

// tokenHash is OpenID Connect's at_hash: the left half of the token's hash,
// with the hash the signature algorithm uses.
func tokenHash(token string, alg jose.SignatureAlgorithm) (string, error) {
	var h crypto.Hash
	switch alg {
	case jose.RS256, jose.PS256, jose.ES256:
		h = crypto.SHA256
	case jose.RS384, jose.PS384, jose.ES384:
		h = crypto.SHA384
	case jose.RS512, jose.PS512, jose.ES512:
		h = crypto.SHA512
	default:
		return "", fmt.Errorf("no hash for %s", alg)
	}
	d := h.New()
	d.Write([]byte(token))
	sum := d.Sum(nil)
	return base64.RawURLEncoding.EncodeToString(sum[:len(sum)/2]), nil
}

func getJSON(ctx context.Context, client *http.Client, u string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponse)).Decode(v); err != nil {
		return fmt.Errorf("%s: %w", u, err)
	}
	return nil
}
