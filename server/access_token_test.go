// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// TestAccessTokenIsJWT checks that the access token is a signed JWT access
// token (RFC 9068): typed at+jwt, signed with the server's own key (the one
// published in its JWKS), carrying the same user as the ID token, and still
// accepted by userinfo, which looks access tokens up by their string.
func TestAccessTokenIsJWT(t *testing.T) {
	s := setupTestServer(t, nil)
	const redirectURI = "https://rp.example.com/callback"

	s.code["test-code"] = &AuthRequest{
		FunnelRP:    s.funnelClients["test-client"],
		ClientID:    "test-client",
		RedirectURI: redirectURI,
		Nonce:       "test-nonce",
		Scopes:      []string{"openid", "email"},
		RemoteUser:  refreshRecheckWhoIs(501, "alice@example.com", map[string]any{"role": "admin"}),
		ValidTill:   time.Now().Add(5 * time.Minute),
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {"test-code"},
		"redirect_uri":  {redirectURI},
		"client_id":     {"test-client"},
		"client_secret": {"test-secret"},
	}
	req := httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	s.serveToken(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("token: got %d: %s", rr.Code, rr.Body.String())
	}
	var resp oidcTokenResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode token response: %v", err)
	}

	at, err := jwt.ParseSigned(resp.AccessToken, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatalf("access token is not a JWT: %v", err)
	}
	if typ := at.Headers[0].ExtraHeaders[jose.HeaderType]; typ != "at+jwt" {
		t.Errorf("typ header: got %v, want at+jwt", typ)
	}

	sk, err := s.oidcPrivateKey()
	if err != nil {
		t.Fatalf("signing key: %v", err)
	}
	var claims map[string]any
	if err := at.Claims(&sk.Key.PublicKey, &claims); err != nil {
		t.Fatalf("access token doesn't verify with the server's key: %v", err)
	}

	want := map[string]any{
		"iss":       "https://test.ts.net",
		"sub":       "userid:501",
		"aud":       "test-client",
		"email":     "alice@example.com",
		"role":      "admin",
		"client_id": "test-client",
		"scope":     "openid email",
	}
	for k, v := range want {
		if claims[k] != v {
			t.Errorf("claim %q: got %v, want %v", k, claims[k], v)
		}
	}
	for _, k := range []string{"exp", "iat", "jti"} {
		if _, ok := claims[k]; !ok {
			t.Errorf("missing claim %q", k)
		}
	}
	if _, ok := claims["nonce"]; ok {
		t.Error("access token carries the ID token's nonce")
	}

	idTok, err := jwt.ParseSigned(resp.IDToken, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatalf("parse id_token: %v", err)
	}
	var idClaims map[string]any
	if err := idTok.UnsafeClaimsWithoutVerification(&idClaims); err != nil {
		t.Fatalf("id_token claims: %v", err)
	}
	if idClaims["jti"] == claims["jti"] {
		t.Error("access token and ID token share a jti")
	}
	if idClaims["nonce"] != "test-nonce" {
		t.Errorf("id_token nonce: got %v, want test-nonce", idClaims["nonce"])
	}

	req = httptest.NewRequest("GET", "/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+resp.AccessToken)
	rr = httptest.NewRecorder()
	s.serveUserInfo(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("userinfo with the JWT access token: got %d: %s", rr.Code, rr.Body.String())
	}
}
