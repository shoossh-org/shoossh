// Portions adapted from OpenPubkey providers/standard_provider.go
// Copyright 2024 OpenPubkey, Apache License 2.0.

package entra

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/shoossh-org/shoossh/internal/dpop"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"golang.org/x/oauth2"
)

// defaultCallbackHTML is the page the browser shows after sign-in. It is
// self-contained: no scripts and nothing loaded from the network.
//
//go:embed callback.html
var defaultCallbackHTML string

// LoginResult is the outcome of a browser sign-in.
type LoginResult struct {
	// IDToken is the verified ID token: who signed in.
	IDToken string
	Claims  *oidc.IDTokenClaims
	// RefreshToken is used in step 2 to get access tokens for APIs.
	RefreshToken string
	// TokenEndpoint is the discovered token endpoint, for step 2.
	TokenEndpoint string
	// PoPHonoured reports whether Entra answered the sign-in with the token
	// type the scheme asks for, a sign that it honours the PoP request. It
	// says nothing about the refresh token, which Entra doesn't bind.
	PoPHonoured bool
	// LoginTokenType is the token_type of the sign-in response.
	LoginTokenType string
}

// Login signs the user in through the browser and returns their ID token and
// a refresh token. Every token request proves possession of prover's key.
func Login(ctx context.Context, cfg Config, prover *dpop.Prover) (*LoginResult, error) {
	scheme := cfg.scheme()
	redirectURI, listeners, err := listenLoopback(cfg.RedirectURIs, cfg.RedirectPort)
	if err != nil {
		return nil, err
	}
	defer func() {
		for _, ln := range listeners {
			ln.Close()
		}
	}()

	transport := &dpop.Transport{Base: cfg.baseTransport(), Prover: prover}
	httpClient := transport.Client()
	if scheme != SchemeDPoP {
		// SHR binds through request parameters, not a DPoP header.
		httpClient = &http.Client{Transport: cfg.baseTransport()}
	}

	// The sign-in's state, nonce and PKCE verifier stay in this process. The
	// zitadel handlers keep them in browser cookies instead, but browsers
	// share localhost cookies across every port, so another local app's
	// "state" or "pkce" cookie can reach the callback and break sign-in.
	state, err := randomString()
	if err != nil {
		return nil, err
	}
	nonce, err := randomString()
	if err != nil {
		return nil, err
	}
	// The login page's path carries a secret. Anyone who can reach the port
	// (other users of this computer share loopback, and so does anything
	// that can use a forwarded port) could otherwise open /login, sign in
	// to Entra as themselves with this sign-in's state and PKCE, and leave
	// their refresh token with this user. Only the URL shoossh prints or
	// opens works; any other path gets a 404.
	loginSecret, err := randomString()
	if err != nil {
		return nil, err
	}
	loginPath := "/login/" + loginSecret
	verifier := oauth2.GenerateVerifier()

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
		// Public client: send client_id in the body, never a secret.
		rp.WithAuthStyle(oauth2.AuthStyleInParams),
		rp.WithSigningAlgsFromDiscovery(),
		rp.WithVerifierOpts(
			rp.WithIssuedAtOffset(time.Minute),
			rp.WithNonce(func(context.Context) string { return nonce }),
		),
	)
	if err != nil {
		return nil, fmt.Errorf("OIDC discovery for %s: %w", cfg.IssuerURL(), err)
	}
	tokenEndpoint := relyingParty.OAuthConfig().Endpoint.TokenURL
	if err := transport.SetTokenEndpoint(tokenEndpoint); err != nil {
		return nil, err
	}

	authOpts := []rp.AuthURLOpt{
		rp.WithCodeChallenge(oauth2.S256ChallengeFromVerifier(verifier)),
		rp.AuthURLOpt(rp.WithURLParam("nonce", nonce)),
	}
	if p := prompts(cfg.Prompt); len(p) > 0 {
		authOpts = append(authOpts, rp.WithPrompt(p...))
	}
	exchangeOpts := []rp.CodeExchangeOpt{rp.WithCodeVerifier(verifier)}
	switch scheme {
	case SchemeDPoP:
		// Bind the authorization code to the key (RFC 9449, section 10).
		authOpts = append(authOpts, rp.AuthURLOpt(rp.WithURLParam("dpop_jkt", prover.Thumbprint())))
	case SchemeSHR:
		for _, p := range shrParams(prover.Thumbprint()) {
			exchangeOpts = append(exchangeOpts, rp.CodeExchangeOpt(p))
		}
	}
	authURL := rp.AuthURL(state, relyingParty, authOpts...)

	callbackHTML := cfg.CallbackHTML
	if callbackHTML == "" {
		callbackHTML = defaultCallbackHTML
	}
	var exchanged sync.Mutex // one code exchange per sign-in
	done := false
	mux := http.NewServeMux()
	mux.HandleFunc("/login/", func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.URL.Path), []byte(loginPath)) != 1 {
			http.NotFound(w, r)
			return
		}
		http.Redirect(w, r, authURL, http.StatusFound)
	})
	mux.HandleFunc(redirectURI.Path, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		// A request without our state didn't come from this sign-in: reject
		// it, and keep waiting for the real callback.
		if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 {
			http.Error(w, "This sign-in link has expired or belongs to another sign-in. Start again from shoossh.", http.StatusBadRequest)
			return
		}
		exchanged.Lock()
		defer exchanged.Unlock()
		if done {
			http.Error(w, "This sign-in has already completed.", http.StatusConflict)
			return
		}
		done = true
		if e := q.Get("error"); e != "" {
			http.Error(w, "Sign-in failed: "+e, http.StatusBadRequest)
			sendErr(fmt.Errorf("sign-in failed: %s: %s", e, firstLine(q.Get("error_description"))))
			return
		}
		tokens, err := rp.CodeExchange[*oidc.IDTokenClaims](r.Context(), q.Get("code"), relyingParty, exchangeOpts...)
		if err != nil {
			http.Error(w, "Sign-in failed. See shoossh for details.", http.StatusBadGateway)
			sendErr(fmt.Errorf("sign-in failed: code exchange: %w", err))
			return
		}
		select {
		case chTokens <- tokens:
		default:
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, callbackHTML)
	})

	server := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	for _, ln := range listeners {
		go func() {
			if err := server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				sendErr(fmt.Errorf("callback server: %w", err))
			}
		}()
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()

	// Open /login on the listener's own host, so the browser reaches the same
	// address family the listener is bound to.
	loginURL := fmt.Sprintf("http://%s%s", redirectURI.Host, loginPath)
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
	result.PoPHonoured = tokens.TokenType != "" && equalFold(tokens.TokenType, scheme.expectedTokenType())
	return result, nil
}

func shrParams(thumbprint string) []rp.URLParamOpt {
	return []rp.URLParamOpt{
		rp.WithURLParam("token_type", "pop"),
		rp.WithURLParam("req_cnf", reqCnf(thumbprint)),
	}
}

// PromptAuto sends no prompt parameter, so Entra can sign the user in
// silently with the browser's existing session (single sign-on).
const PromptAuto = "auto"

func prompts(p string) []string {
	switch p {
	case "":
		return []string{"select_account"}
	case PromptAuto:
		return nil
	}
	return []string{p}
}

// firstLine trims the trace and correlation IDs Entra appends to
// error_description on new lines.
func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		return s[:i]
	}
	return s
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
