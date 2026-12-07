// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package server

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/client/local"
)

// TestRefreshTokenReuseInterval follows a relying party like the Incus web UI:
// a public client that signs in with PKCE and no secret, then, when its access
// token expires, refreshes from several requests at once with the same refresh
// token. Each of those refreshes must succeed. Once the reuse interval is over,
// the used token must be refused.
func TestRefreshTokenReuseInterval(t *testing.T) {
	const (
		clientID    = "public-client"
		redirectURI = "https://incus.example.com/oidc/callback"
		verifier    = "a-code-verifier-that-is-at-least-forty-three-characters-long"
	)
	whois := &whoisRoundTripper{response: refreshRecheckWhoIs(501, "alice@example.com", nil)}
	srv := setupTestServer(t, &local.Client{Transport: whois})
	srv.funnelClients[clientID] = &FunnelClient{
		ID:                      clientID,
		Name:                    "Public Client",
		RedirectURIs:            []string{redirectURI},
		TokenEndpointAuthMethod: "none",
	}

	postToken := func(form url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		srv.serveToken(rr, req)
		return rr
	}
	refresh := func(rt string) *httptest.ResponseRecorder {
		return postToken(url.Values{
			"grant_type":    {"refresh_token"},
			"refresh_token": {rt},
			"client_id":     {clientID},
		})
	}

	// Sign in with PKCE and no client secret.
	challenge := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"response_type":         {"code"},
		"scope":                 {"openid email offline_access"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
	}
	req := httptest.NewRequest("GET", "/authorize?"+q.Encode(), nil)
	req.RemoteAddr = "100.64.0.10:12345"
	rr := httptest.NewRecorder()
	srv.serveAuthorize(rr, req)
	if rr.Code != http.StatusFound {
		t.Fatalf("authorize: got %d: %s", rr.Code, rr.Body.String())
	}
	loc, err := url.Parse(rr.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse redirect: %v", err)
	}
	rr = postToken(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {loc.Query().Get("code")},
		"redirect_uri":  {redirectURI},
		"client_id":     {clientID},
		"code_verifier": {verifier},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("code exchange: got %d: %s", rr.Code, rr.Body.String())
	}
	var tok oidcTokenResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &tok); err != nil {
		t.Fatalf("decode token response: %v", err)
	}

	// Refresh with the same token from several requests at once.
	const parallel = 5
	results := make([]*httptest.ResponseRecorder, parallel)
	var wg sync.WaitGroup
	for i := range parallel {
		wg.Go(func() { results[i] = refresh(tok.RefreshToken) })
	}
	wg.Wait()

	newTokens := make(map[string]bool)
	for i, rr := range results {
		if rr.Code != http.StatusOK {
			t.Fatalf("parallel refresh %d: got %d: %s", i, rr.Code, rr.Body.String())
		}
		var got oidcTokenResponse
		if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
			t.Fatalf("decode refresh %d: %v", i, err)
		}
		newTokens[got.RefreshToken] = true
	}
	if len(newTokens) != parallel {
		t.Errorf("got %d distinct new refresh tokens from %d refreshes, want %d", len(newTokens), parallel, parallel)
	}

	// The used token now lives only for the reuse interval.
	srv.mu.Lock()
	stored, ok := srv.refreshToken[tok.RefreshToken]
	var validTill time.Time
	if ok {
		validTill = stored.ValidTill
	}
	srv.mu.Unlock()
	if !ok {
		t.Fatal("used refresh token was removed before its reuse interval ended")
	}
	if limit := time.Now().Add(RefreshTokenReuseInterval); validTill.After(limit) {
		t.Errorf("used refresh token valid till %v, want no later than %v", validTill, limit)
	}

	// After the interval, it's refused and removed.
	srv.mu.Lock()
	stored.ValidTill = time.Now().Add(-time.Second)
	srv.mu.Unlock()
	rr = refresh(tok.RefreshToken)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), ecInvalidGrant) {
		t.Errorf("refresh after the reuse interval: got %d: %s, want invalid_grant", rr.Code, rr.Body.String())
	}
	srv.mu.Lock()
	_, ok = srv.refreshToken[tok.RefreshToken]
	srv.mu.Unlock()
	if ok {
		t.Error("expired refresh token was not removed")
	}

	// The tokens issued during the interval still work.
	for rt := range newTokens {
		if rr := refresh(rt); rr.Code != http.StatusOK {
			t.Errorf("refresh with a token issued during the interval: got %d: %s", rr.Code, rr.Body.String())
		}
	}
}
