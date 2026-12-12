// Portions adapted from OpenPubkey providers/standard_provider.go
// Copyright 2024 OpenPubkey, Apache License 2.0.

package entra

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/openpubkey/openpubkey/providers"
	"github.com/shoossh-org/shoosh/internal/dpop"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	httphelper "github.com/zitadel/oidc/v3/pkg/http"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"golang.org/x/oauth2"
)

const defaultCallbackHTML = "<!doctype html><title>shoosh</title><p>Signed in. You can close this window and return to shoosh.</p>"

// LoginResult is the outcome of a browser sign-in.
type LoginResult struct {
	// IDToken is the verified ID token: who signed in.
	IDToken string
	Claims  *oidc.IDTokenClaims
	// RefreshToken is used in step 2 to get access tokens for APIs.
	RefreshToken string
	// TokenEndpoint is the discovered token endpoint, for step 2.
	TokenEndpoint string
	// RefreshTokenBound reports whether Entra's response says the refresh
	// token is bound to the key (token_type matched the scheme). Entra doesn't
	// put the refresh token's binding anywhere a client can check it directly.
	RefreshTokenBound bool
	// LoginTokenType is the token_type of the sign-in response.
	LoginTokenType string
}

// Login signs the user in through the browser and returns their ID token and
// a refresh token. Every token request proves possession of prover's key.
func Login(ctx context.Context, cfg Config, prover *dpop.Prover) (*LoginResult, error) {
	scheme := cfg.scheme()
	redirectURIs := cfg.RedirectURIs
	if len(redirectURIs) == 0 {
		redirectURIs = DefaultRedirectURIs
	}
	redirectURI, ln, err := providers.FindAvailablePort(redirectURIs)
	if err != nil {
		return nil, err
	}
	defer ln.Close()

	transport := &dpop.Transport{Base: cfg.baseTransport(), Prover: prover}
	httpClient := transport.Client()
	if scheme != SchemeDPoP {
		// SHR binds through request parameters, not a DPoP header.
		httpClient = &http.Client{Transport: cfg.baseTransport()}
	}

	cookieHandler, err := newCookieHandler()
	if err != nil {
		return nil, err
	}
	nonce, err := randomString()
	if err != nil {
		return nil, err
	}

	chTokens := make(chan *oidc.Tokens[*oidc.IDTokenClaims], 1)
	chErr := make(chan error, 1)
	sendErr := func(err error) {
		select {
		case chErr <- err:
		default:
		}
	}

	relyingParty, err := rp.NewRelyingPartyOIDC(ctx,
		cfg.IssuerURL(), cfg.ClientID, "", redirectURI.String(), LoginScopes,
		rp.WithHTTPClient(httpClient),
		rp.WithCookieHandler(cookieHandler),
		rp.WithPKCE(cookieHandler),
		// Public client: send client_id in the body, never a secret.
		rp.WithAuthStyle(oauth2.AuthStyleInParams),
		rp.WithSigningAlgsFromDiscovery(),
		rp.WithVerifierOpts(
			rp.WithIssuedAtOffset(time.Minute),
			rp.WithNonce(func(context.Context) string { return nonce }),
		),
		rp.WithErrorHandler(func(w http.ResponseWriter, r *http.Request, errorType, errorDesc, state string) {
			http.Error(w, errorType+": "+errorDesc, http.StatusInternalServerError)
			sendErr(fmt.Errorf("sign-in failed: %s: %s", errorType, errorDesc))
		}),
		rp.WithUnauthorizedHandler(func(w http.ResponseWriter, r *http.Request, desc, state string) {
			http.Error(w, desc, http.StatusUnauthorized)
			sendErr(fmt.Errorf("sign-in failed: %s", desc))
		}),
	)
	if err != nil {
		return nil, fmt.Errorf("OIDC discovery for %s: %w", cfg.IssuerURL(), err)
	}
	tokenEndpoint := relyingParty.OAuthConfig().Endpoint.TokenURL
	if err := transport.SetTokenEndpoint(tokenEndpoint); err != nil {
		return nil, err
	}

	authParams := []rp.URLParamOpt{
		rp.WithURLParam("nonce", nonce),
		rp.WithPromptURLParam(promptOrDefault(cfg.Prompt)),
	}
	var exchangeParams []rp.URLParamOpt
	switch scheme {
	case SchemeDPoP:
		// Bind the authorization code to the key (RFC 9449, section 10).
		authParams = append(authParams, rp.WithURLParam("dpop_jkt", prover.Thumbprint()))
	case SchemeSHR:
		exchangeParams = shrParams(prover.Thumbprint())
	}

	callbackHTML := cfg.CallbackHTML
	if callbackHTML == "" {
		callbackHTML = defaultCallbackHTML
	}
	mux := http.NewServeMux()
	mux.Handle("/login", rp.AuthURLHandler(func() string {
		s, _ := randomString()
		return s
	}, relyingParty, authParams...))
	mux.Handle(redirectURI.Path, rp.CodeExchangeHandler(
		func(w http.ResponseWriter, r *http.Request, tokens *oidc.Tokens[*oidc.IDTokenClaims], state string, _ rp.RelyingParty) {
			select {
			case chTokens <- tokens:
			default:
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, callbackHTML)
		}, relyingParty, exchangeParams...))

	server := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if err := server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			sendErr(fmt.Errorf("callback server: %w", err))
		}
	}()
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()

	// Open /login on the listener's own host, so the browser reaches the same
	// address family the listener is bound to.
	loginURL := fmt.Sprintf("http://%s/login", redirectURI.Host)
	_, _ = fmt.Fprintf(cfg.out(), "Sign in at: %s\n", loginURL)
	if cfg.OpenURL != nil {
		if err := cfg.OpenURL(loginURL); err != nil {
			_, _ = fmt.Fprintf(cfg.out(), "Couldn't open a browser (%v). Open the URL above yourself.\n", err)
		}
	}

	var tokens *oidc.Tokens[*oidc.IDTokenClaims]
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case err := <-chErr:
		return nil, err
	case tokens = <-chTokens:
	}

	if tokens.RefreshToken == "" {
		return nil, errors.New("Entra returned no refresh token; check that the app registration allows public client flows and that offline_access was granted")
	}
	result := &LoginResult{
		IDToken:        tokens.IDToken,
		Claims:         tokens.IDTokenClaims,
		RefreshToken:   tokens.RefreshToken,
		TokenEndpoint:  tokenEndpoint,
		LoginTokenType: tokens.TokenType,
	}
	result.RefreshTokenBound = tokens.TokenType != "" && equalFold(tokens.TokenType, scheme.expectedTokenType())
	return result, nil
}

func shrParams(thumbprint string) []rp.URLParamOpt {
	return []rp.URLParamOpt{
		rp.WithURLParam("token_type", "pop"),
		rp.WithURLParam("req_cnf", reqCnf(thumbprint)),
	}
}

func promptOrDefault(p string) string {
	if p == "" {
		return "select_account"
	}
	return p
}

func newCookieHandler() (*httphelper.CookieHandler, error) {
	hashKey := make([]byte, 64)
	blockKey := make([]byte, 32)
	if _, err := rand.Read(hashKey); err != nil {
		return nil, err
	}
	if _, err := rand.Read(blockKey); err != nil {
		return nil, err
	}
	// The callback is plain http on loopback, so the cookies can't be Secure.
	return httphelper.NewCookieHandler(hashKey, blockKey, httphelper.WithUnsecure()), nil
}

func randomString() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func jwkThumbprint(raw json.RawMessage) string {
	var jwk jose.JSONWebKey
	if err := json.Unmarshal(raw, &jwk); err != nil || !jwk.Valid() {
		return ""
	}
	t, err := dpop.Thumbprint(&jwk)
	if err != nil {
		return ""
	}
	return t
}
