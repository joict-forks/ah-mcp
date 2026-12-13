package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	testPassword = "correct horse"
	testStatic   = "static-token"
	testRedirect = "https://client.example/callback"
)

func newTestOAuth(t *testing.T) (*oauthServer, *httptest.Server, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "oauth.json")
	s, err := newOAuthServer("https://ah.example", testPassword, testStatic, path)
	if err != nil {
		t.Fatal(err)
	}
	mcp := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "mcp ok") })
	srv := httptest.NewServer(s.Handler(mcp))
	t.Cleanup(srv.Close)
	return s, srv, path
}

var noRedirect = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func getJSON(t *testing.T, resp *http.Response) map[string]any {
	t.Helper()
	defer resp.Body.Close()
	var m map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

func mcpStatus(t *testing.T, srv *httptest.Server, bearer, query string) int {
	t.Helper()
	req, _ := http.NewRequest("POST", srv.URL+"/mcp"+query, strings.NewReader("{}"))
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func register(t *testing.T, srv *httptest.Server, body string) map[string]any {
	t.Helper()
	resp, err := http.Post(srv.URL+"/oauth/register", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register: %d", resp.StatusCode)
	}
	return getJSON(t, resp)
}

func pkce() (verifier, challenge string) {
	verifier = "a-verifier-that-is-long-enough-for-pkce-0123456789"
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

func authorizeForm(clientID, challenge, password string) url.Values {
	return url.Values{
		"client_id": {clientID}, "redirect_uri": {testRedirect}, "response_type": {"code"},
		"state": {"xyz"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"password": {password},
	}
}

func TestDiscoveryAndChallenge(t *testing.T) {
	_, srv, _ := newTestOAuth(t)

	req, _ := http.NewRequest("POST", srv.URL+"/mcp", nil)
	resp, _ := http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("unauthenticated /mcp: %d", resp.StatusCode)
	}
	want := `Bearer resource_metadata="https://ah.example/.well-known/oauth-protected-resource/mcp"`
	if got := resp.Header.Get("WWW-Authenticate"); got != want {
		t.Fatalf("WWW-Authenticate = %q", got)
	}

	for _, p := range []string{"/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"} {
		resp, _ := http.Get(srv.URL + p)
		m := getJSON(t, resp)
		if m["resource"] != "https://ah.example/mcp" || m["authorization_servers"].([]any)[0] != "https://ah.example" {
			t.Fatalf("%s: %v", p, m)
		}
	}
	for _, p := range []string{"/.well-known/oauth-authorization-server", "/.well-known/oauth-authorization-server/mcp", "/.well-known/openid-configuration"} {
		resp, _ := http.Get(srv.URL + p)
		m := getJSON(t, resp)
		if m["token_endpoint"] != "https://ah.example/oauth/token" || m["registration_endpoint"] != "https://ah.example/oauth/register" {
			t.Fatalf("%s: %v", p, m)
		}
	}
}

func TestStaticTokenStillWorks(t *testing.T) {
	_, srv, _ := newTestOAuth(t)
	if c := mcpStatus(t, srv, testStatic, ""); c != 200 {
		t.Fatalf("bearer static token: %d", c)
	}
	if c := mcpStatus(t, srv, "", "?token="+testStatic); c != 200 {
		t.Fatalf("query static token: %d", c)
	}
	if c := mcpStatus(t, srv, "wrong", ""); c != 401 {
		t.Fatalf("wrong token: %d", c)
	}
}

func TestFullFlowPublicClient(t *testing.T) {
	s, srv, path := newTestOAuth(t)
	cl := register(t, srv, `{"redirect_uris":["`+testRedirect+`"],"client_name":"Gemini","token_endpoint_auth_method":"none"}`)
	id := cl["client_id"].(string)
	if _, has := cl["client_secret"]; has {
		t.Fatal("public client got a secret")
	}
	verifier, challenge := pkce()

	// The login page renders and escapes the client name.
	q := authorizeForm(id, challenge, "")
	q.Del("password")
	resp, _ := http.Get(srv.URL + "/oauth/authorize?" + q.Encode())
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "<b>Gemini</b>") || !strings.Contains(string(body), `name="code_challenge"`) {
		t.Fatalf("login page: %d %s", resp.StatusCode, body)
	}

	// Wrong password: page again, no redirect.
	resp, _ = noRedirect.PostForm(srv.URL+"/oauth/authorize", authorizeForm(id, challenge, "nope"))
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("wrong password: %d", resp.StatusCode)
	}

	resp, _ = noRedirect.PostForm(srv.URL+"/oauth/authorize", authorizeForm(id, challenge, testPassword))
	resp.Body.Close()
	if resp.StatusCode != 302 {
		t.Fatalf("authorize: %d", resp.StatusCode)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if !strings.HasPrefix(loc.String(), testRedirect+"?") || loc.Query().Get("state") != "xyz" {
		t.Fatalf("redirect: %s", loc)
	}
	code := loc.Query().Get("code")

	// Wrong verifier burns the code.
	resp, _ = http.PostForm(srv.URL+"/oauth/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {id}, "code_verifier": {"bad"}, "redirect_uri": {testRedirect}})
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("bad verifier: %d", resp.StatusCode)
	}
	resp, _ = noRedirect.PostForm(srv.URL+"/oauth/authorize", authorizeForm(id, challenge, testPassword))
	resp.Body.Close()
	loc, _ = url.Parse(resp.Header.Get("Location"))
	code = loc.Query().Get("code")

	resp, _ = http.PostForm(srv.URL+"/oauth/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {id}, "code_verifier": {verifier}, "redirect_uri": {testRedirect}})
	if resp.StatusCode != 200 {
		t.Fatalf("token: %d", resp.StatusCode)
	}
	tok := getJSON(t, resp)
	access, refresh := tok["access_token"].(string), tok["refresh_token"].(string)
	if c := mcpStatus(t, srv, access, ""); c != 200 {
		t.Fatalf("access token on /mcp: %d", c)
	}
	if c := mcpStatus(t, srv, refresh, ""); c != 401 {
		t.Fatalf("refresh token accepted as access token: %d", c)
	}

	// Code is single use.
	resp, _ = http.PostForm(srv.URL+"/oauth/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {id}, "code_verifier": {verifier}})
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("code reuse: %d", resp.StatusCode)
	}

	// Refresh rotates: new pair works, old refresh token does not.
	resp, _ = http.PostForm(srv.URL+"/oauth/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {id}})
	if resp.StatusCode != 200 {
		t.Fatalf("refresh: %d", resp.StatusCode)
	}
	tok2 := getJSON(t, resp)
	resp, _ = http.PostForm(srv.URL+"/oauth/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {id}})
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("old refresh token reused: %d", resp.StatusCode)
	}

	// State survives a restart; access tokens expire.
	s2, err := newOAuthServer("https://ah.example", testPassword, "", path)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+tok2["access_token"].(string))
	if !s2.authenticated(req) {
		t.Fatal("token lost after restart")
	}
	s2.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if s2.authenticated(req) {
		t.Fatal("expired access token accepted")
	}
	_ = s
}

func TestConfidentialClientNeedsSecret(t *testing.T) {
	_, srv, _ := newTestOAuth(t)
	cl := register(t, srv, `{"redirect_uris":["`+testRedirect+`"]}`)
	id, secret := cl["client_id"].(string), cl["client_secret"].(string)
	verifier, challenge := pkce()

	code := func() string {
		resp, _ := noRedirect.PostForm(srv.URL+"/oauth/authorize", authorizeForm(id, challenge, testPassword))
		resp.Body.Close()
		loc, _ := url.Parse(resp.Header.Get("Location"))
		return loc.Query().Get("code")
	}
	resp, _ := http.PostForm(srv.URL+"/oauth/token", url.Values{"grant_type": {"authorization_code"}, "code": {code()}, "client_id": {id}, "client_secret": {"wrong"}, "code_verifier": {verifier}})
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("wrong secret: %d", resp.StatusCode)
	}
	req, _ := http.NewRequest("POST", srv.URL+"/oauth/token", strings.NewReader(url.Values{"grant_type": {"authorization_code"}, "code": {code()}, "code_verifier": {verifier}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(id, secret)
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("basic auth: %d", resp.StatusCode)
	}
}

func TestAuthorizeRejectsBadRequests(t *testing.T) {
	_, srv, _ := newTestOAuth(t)
	cl := register(t, srv, `{"redirect_uris":["`+testRedirect+`"],"token_endpoint_auth_method":"none"}`)
	id := cl["client_id"].(string)
	_, challenge := pkce()

	// Unknown client or unregistered redirect: error page, never a redirect.
	for _, q := range []url.Values{
		authorizeForm("nobody", challenge, testPassword),
		func() url.Values {
			v := authorizeForm(id, challenge, testPassword)
			v.Set("redirect_uri", "https://evil.example/cb")
			return v
		}(),
	} {
		resp, _ := noRedirect.PostForm(srv.URL+"/oauth/authorize", q)
		resp.Body.Close()
		if resp.StatusCode != 400 {
			t.Fatalf("bad client/redirect: %d", resp.StatusCode)
		}
	}
	// Missing PKCE: error back to the client.
	q := authorizeForm(id, "", testPassword)
	q.Del("code_challenge_method")
	resp, _ := noRedirect.PostForm(srv.URL+"/oauth/authorize", q)
	resp.Body.Close()
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != 302 || loc.Query().Get("error") != "invalid_request" {
		t.Fatalf("missing PKCE: %d %s", resp.StatusCode, loc)
	}
	// Registration only takes https or loopback redirect URIs.
	resp, _ = http.Post(srv.URL+"/oauth/register", "application/json", strings.NewReader(`{"redirect_uris":["http://evil.example/cb"]}`))
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("http redirect registered: %d", resp.StatusCode)
	}
}

func TestLoginLockout(t *testing.T) {
	s, _, _ := newTestOAuth(t)
	for i := 0; i < loginFailLimit; i++ {
		s.recordLoginFailure()
	}
	if s.allowLoginAttempt() {
		t.Fatal("not locked after limit")
	}
	s.now = func() time.Time { return time.Now().Add(loginFailWindow + time.Minute) }
	if !s.allowLoginAttempt() {
		t.Fatal("still locked after window")
	}
}
