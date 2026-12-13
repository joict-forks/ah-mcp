package main

// MCP OAuth for the streamable-http transport, so that clients which only
// speak the MCP authorization spec (Gemini, ChatGPT) can connect.
//
// The server is its own authorization server: dynamic client registration,
// a password page at /oauth/authorize, authorization codes with PKCE (S256),
// access tokens (1 hour) and rotating refresh tokens (90 days). Discovery is
// served at the RFC 9728 and RFC 8414 well-known paths, and unauthenticated
// requests get a WWW-Authenticate header that points at it.
//
// The static AH_MCP_TOKEN keeps working next to it (header or ?token=), so
// existing connectors do not break.
//
// Clients and token hashes are kept in a JSON file so a restart does not log
// clients out. Tokens are stored only as SHA-256 hashes.

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"html/template"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	accessTokenTTL  = time.Hour
	refreshTokenTTL = 90 * 24 * time.Hour
	authCodeTTL     = 5 * time.Minute

	// Brute-force guard on the password page.
	loginFailWindow = 15 * time.Minute
	loginFailLimit  = 20
)

type oauthClient struct {
	Name         string    `json:"name,omitempty"`
	RedirectURIs []string  `json:"redirect_uris"`
	SecretHash   string    `json:"secret_hash,omitempty"`
	Created      time.Time `json:"created"`
}

type oauthToken struct {
	Kind     string    `json:"kind"` // "access" or "refresh"
	ClientID string    `json:"client_id"`
	Expires  time.Time `json:"expires"`
}

type oauthCode struct {
	clientID      string
	redirectURI   string
	codeChallenge string
	expires       time.Time
}

type oauthStore struct {
	Clients map[string]*oauthClient `json:"clients"`
	Tokens  map[string]*oauthToken  `json:"tokens"` // key: sha256 hex of the token
}

type oauthServer struct {
	baseURL     string
	password    string
	staticToken string
	statePath   string
	now         func() time.Time

	mu       sync.Mutex
	state    oauthStore
	codes    map[string]*oauthCode
	failures []time.Time
}

func newOAuthServer(baseURL, password, staticToken, statePath string) (*oauthServer, error) {
	s := &oauthServer{
		baseURL:     strings.TrimRight(baseURL, "/"),
		password:    password,
		staticToken: staticToken,
		statePath:   statePath,
		now:         time.Now,
		codes:       map[string]*oauthCode{},
		state:       oauthStore{Clients: map[string]*oauthClient{}, Tokens: map[string]*oauthToken{}},
	}
	b, err := os.ReadFile(statePath)
	switch {
	case err == nil:
		if err := json.Unmarshal(b, &s.state); err != nil {
			return nil, err
		}
		if s.state.Clients == nil {
			s.state.Clients = map[string]*oauthClient{}
		}
		if s.state.Tokens == nil {
			s.state.Tokens = map[string]*oauthToken{}
		}
	case !os.IsNotExist(err):
		return nil, err
	}
	return s, nil
}

// saveLocked writes the state file atomically. Caller holds s.mu.
func (s *oauthServer) saveLocked() error {
	now := s.now()
	for k, t := range s.state.Tokens {
		if now.After(t.Expires) {
			delete(s.state.Tokens, k)
		}
	}
	b, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.statePath + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, s.statePath)
}

func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

func equalSecret(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (s *oauthServer) resourceURL() string { return s.baseURL + "/mcp" }

func (s *oauthServer) resourceMetadataURL() string {
	return s.baseURL + "/.well-known/oauth-protected-resource/mcp"
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func oauthError(w http.ResponseWriter, status int, code, desc string) {
	writeJSON(w, status, map[string]string{"error": code, "error_description": desc})
}

// Handler wraps the MCP handler: it serves discovery and the OAuth endpoints
// and lets only authenticated requests through to next.
func (s *oauthServer) Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.HasPrefix(p, "/.well-known/") || strings.HasPrefix(p, "/oauth/") {
			// Browser-based clients read discovery and call these cross-origin.
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, MCP-Protocol-Version")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		switch {
		case p == "/.well-known/oauth-protected-resource" || strings.HasPrefix(p, "/.well-known/oauth-protected-resource/"):
			s.protectedResource(w)
		case p == "/.well-known/oauth-authorization-server" || strings.HasPrefix(p, "/.well-known/oauth-authorization-server/") ||
			p == "/.well-known/openid-configuration" || strings.HasPrefix(p, "/.well-known/openid-configuration/"):
			s.authServerMetadata(w)
		case p == "/oauth/register":
			s.register(w, r)
		case p == "/oauth/authorize":
			s.authorize(w, r)
		case p == "/oauth/token":
			s.token(w, r)
		default:
			if s.authenticated(r) {
				next.ServeHTTP(w, r)
				return
			}
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+s.resourceMetadataURL()+`"`)
			oauthError(w, http.StatusUnauthorized, "invalid_token", "authentication required")
		}
	})
}

func (s *oauthServer) authenticated(r *http.Request) bool {
	bearer, hasBearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if s.staticToken != "" {
		if hasBearer && equalSecret(bearer, s.staticToken) {
			return true
		}
		if q := r.URL.Query().Get("token"); q != "" && equalSecret(q, s.staticToken) {
			return true
		}
	}
	if !hasBearer || bearer == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.state.Tokens[hashToken(bearer)]
	return ok && t.Kind == "access" && s.now().Before(t.Expires)
}

func (s *oauthServer) protectedResource(w http.ResponseWriter) {
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 s.resourceURL(),
		"authorization_servers":    []string{s.baseURL},
		"bearer_methods_supported": []string{"header"},
		"resource_name":            "Albert Heijn MCP",
	})
}

func (s *oauthServer) authServerMetadata(w http.ResponseWriter) {
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                s.baseURL,
		"authorization_endpoint":                s.baseURL + "/oauth/authorize",
		"token_endpoint":                        s.baseURL + "/oauth/token",
		"registration_endpoint":                 s.baseURL + "/oauth/register",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"none", "client_secret_post", "client_secret_basic"},
		"scopes_supported":                      []string{"mcp"},
	})
}

// validRedirect accepts https URLs, and http only for loopback (CLI clients).
func validRedirect(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Fragment != "" {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		h := u.Hostname()
		return h == "localhost" || h == "127.0.0.1" || h == "::1"
	}
	return false
}

func (s *oauthServer) register(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		oauthError(w, http.StatusMethodNotAllowed, "invalid_request", "POST only")
		return
	}
	var req struct {
		RedirectURIs []string `json:"redirect_uris"`
		ClientName   string   `json:"client_name"`
		AuthMethod   string   `json:"token_endpoint_auth_method"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata", "body must be JSON")
		return
	}
	if len(req.RedirectURIs) == 0 || len(req.RedirectURIs) > 10 {
		oauthError(w, http.StatusBadRequest, "invalid_redirect_uri", "give 1 to 10 redirect_uris")
		return
	}
	for _, u := range req.RedirectURIs {
		if !validRedirect(u) {
			oauthError(w, http.StatusBadRequest, "invalid_redirect_uri", "redirect_uris must be https, or http on localhost")
			return
		}
	}
	method := req.AuthMethod
	if method == "" {
		method = "client_secret_basic"
	}
	if method != "none" && method != "client_secret_post" && method != "client_secret_basic" {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata", "unsupported token_endpoint_auth_method")
		return
	}
	if len(req.ClientName) > 200 {
		req.ClientName = req.ClientName[:200]
	}
	id := randomToken()
	c := &oauthClient{Name: req.ClientName, RedirectURIs: req.RedirectURIs, Created: s.now().UTC()}
	resp := map[string]any{
		"client_id":                  id,
		"client_id_issued_at":        s.now().Unix(),
		"redirect_uris":              req.RedirectURIs,
		"token_endpoint_auth_method": method,
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
	}
	if req.ClientName != "" {
		resp["client_name"] = req.ClientName
	}
	if method != "none" {
		secret := randomToken()
		c.SecretHash = hashToken(secret)
		resp["client_secret"] = secret
		resp["client_secret_expires_at"] = 0
	}
	s.mu.Lock()
	s.state.Clients[id] = c
	err := s.saveLocked()
	s.mu.Unlock()
	if err != nil {
		oauthError(w, http.StatusInternalServerError, "server_error", "could not save client")
		return
	}
	writeJSON(w, http.StatusCreated, resp)
}

var loginPage = template.Must(template.New("login").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Albert Heijn MCP – sign in</title>
<style>
body{font-family:system-ui,sans-serif;background:#f4f6f8;color:#1b1f23;display:grid;place-items:center;min-height:100vh;margin:0}
@media (prefers-color-scheme:dark){body{background:#15181c;color:#e6e8ea}form{background:#1f2328!important}input{background:#15181c;color:inherit;border-color:#3a4048!important}}
form{background:#fff;padding:2rem;border-radius:12px;box-shadow:0 2px 12px rgba(0,0,0,.08);width:min(22rem,90vw)}
h1{font-size:1.2rem;margin:0 0 .3rem}p{margin:0 0 1.2rem;font-size:.9rem;opacity:.75}
input{width:100%;box-sizing:border-box;padding:.65rem;border:1px solid #c9ced4;border-radius:8px;font-size:1rem}
button{margin-top:1rem;width:100%;padding:.7rem;border:0;border-radius:8px;background:#00a0e2;color:#fff;font-size:1rem;cursor:pointer}
.err{color:#d1242f;opacity:1}
</style></head><body>
<form method="post" action="/oauth/authorize">
<h1>Albert Heijn MCP</h1>
<p>{{if .Client}}<b>{{.Client}}</b> wants{{else}}An app wants{{end}} access to your Albert Heijn tools.</p>
{{if .Error}}<p class="err">{{.Error}}</p>{{end}}
<input type="password" name="password" placeholder="Password" autocomplete="current-password" autofocus required>
{{range $k, $v := .Params}}<input type="hidden" name="{{$k}}" value="{{$v}}">{{end}}
<button type="submit">Allow</button>
</form></body></html>`))

func (s *oauthServer) authorize(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	get := r.Form.Get
	clientID, redirectURI := get("client_id"), get("redirect_uri")

	s.mu.Lock()
	client := s.state.Clients[clientID]
	s.mu.Unlock()
	// Without a known client and registered redirect URI, show an error here
	// instead of redirecting anywhere.
	if client == nil {
		http.Error(w, "unknown client_id: register the client first", http.StatusBadRequest)
		return
	}
	if redirectURI == "" && len(client.RedirectURIs) == 1 {
		redirectURI = client.RedirectURIs[0]
	}
	if !slices.Contains(client.RedirectURIs, redirectURI) {
		http.Error(w, "redirect_uri is not registered for this client", http.StatusBadRequest)
		return
	}

	redirectErr := func(code, desc string) {
		u, _ := url.Parse(redirectURI)
		q := u.Query()
		q.Set("error", code)
		q.Set("error_description", desc)
		if st := get("state"); st != "" {
			q.Set("state", st)
		}
		u.RawQuery = q.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
	}
	if get("response_type") != "code" {
		redirectErr("unsupported_response_type", "only response_type=code is supported")
		return
	}
	if get("code_challenge") == "" || get("code_challenge_method") != "S256" {
		redirectErr("invalid_request", "PKCE with code_challenge_method=S256 is required")
		return
	}

	params := map[string]string{"client_id": clientID, "redirect_uri": redirectURI, "response_type": "code"}
	for _, k := range []string{"state", "code_challenge", "code_challenge_method", "scope", "resource"} {
		if v := get(k); v != "" {
			params[k] = v
		}
	}
	show := func(status int, msg string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https: http://localhost:* http://127.0.0.1:*")
		w.WriteHeader(status)
		_ = loginPage.Execute(w, map[string]any{"Client": client.Name, "Error": msg, "Params": params})
	}
	if r.Method == http.MethodGet {
		show(http.StatusOK, "")
		return
	}

	if !s.allowLoginAttempt() {
		show(http.StatusTooManyRequests, "Too many wrong passwords. Try again in 15 minutes.")
		return
	}
	if !equalSecret(get("password"), s.password) {
		s.recordLoginFailure()
		time.Sleep(time.Second)
		show(http.StatusUnauthorized, "Wrong password.")
		return
	}

	code := randomToken()
	s.mu.Lock()
	s.codes[hashToken(code)] = &oauthCode{
		clientID:      clientID,
		redirectURI:   redirectURI,
		codeChallenge: get("code_challenge"),
		expires:       s.now().Add(authCodeTTL),
	}
	s.mu.Unlock()

	u, _ := url.Parse(redirectURI)
	q := u.Query()
	q.Set("code", code)
	if st := get("state"); st != "" {
		q.Set("state", st)
	}
	q.Set("iss", s.baseURL)
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (s *oauthServer) allowLoginAttempt() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	cutoff := s.now().Add(-loginFailWindow)
	s.failures = slices.DeleteFunc(s.failures, func(t time.Time) bool { return t.Before(cutoff) })
	return len(s.failures) < loginFailLimit
}

func (s *oauthServer) recordLoginFailure() {
	s.mu.Lock()
	s.failures = append(s.failures, s.now())
	s.mu.Unlock()
}

// clientFromRequest authenticates the client at the token endpoint.
// Caller holds s.mu.
func (s *oauthServer) clientFromRequestLocked(r *http.Request) (string, *oauthClient, bool) {
	id, secret, basic := r.BasicAuth()
	if basic {
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
	} else {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	c := s.state.Clients[id]
	if c == nil {
		return "", nil, false
	}
	if c.SecretHash != "" && !equalSecret(hashToken(secret), c.SecretHash) {
		return "", nil, false
	}
	return id, c, true
}

func (s *oauthServer) issueTokensLocked(clientID string) (map[string]any, error) {
	access, refresh := randomToken(), randomToken()
	now := s.now()
	s.state.Tokens[hashToken(access)] = &oauthToken{Kind: "access", ClientID: clientID, Expires: now.Add(accessTokenTTL)}
	s.state.Tokens[hashToken(refresh)] = &oauthToken{Kind: "refresh", ClientID: clientID, Expires: now.Add(refreshTokenTTL)}
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	return map[string]any{
		"access_token":  access,
		"token_type":    "Bearer",
		"expires_in":    int(accessTokenTTL.Seconds()),
		"refresh_token": refresh,
		"scope":         "mcp",
	}, nil
}

func (s *oauthServer) token(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		oauthError(w, http.StatusMethodNotAllowed, "invalid_request", "POST only")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", "bad form body")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	clientID, _, ok := s.clientFromRequestLocked(r)
	if !ok {
		oauthError(w, http.StatusUnauthorized, "invalid_client", "unknown client or wrong secret")
		return
	}
	f := r.PostForm.Get
	switch f("grant_type") {
	case "authorization_code":
		key := hashToken(f("code"))
		c := s.codes[key]
		delete(s.codes, key) // single use, also on failure
		if c == nil || s.now().After(c.expires) || c.clientID != clientID {
			oauthError(w, http.StatusBadRequest, "invalid_grant", "code is invalid or expired")
			return
		}
		if ru := f("redirect_uri"); ru != "" && ru != c.redirectURI {
			oauthError(w, http.StatusBadRequest, "invalid_grant", "redirect_uri does not match")
			return
		}
		sum := sha256.Sum256([]byte(f("code_verifier")))
		if f("code_verifier") == "" || !equalSecret(base64.RawURLEncoding.EncodeToString(sum[:]), c.codeChallenge) {
			oauthError(w, http.StatusBadRequest, "invalid_grant", "code_verifier does not match")
			return
		}
	case "refresh_token":
		key := hashToken(f("refresh_token"))
		t := s.state.Tokens[key]
		if t == nil || t.Kind != "refresh" || t.ClientID != clientID || s.now().After(t.Expires) {
			oauthError(w, http.StatusBadRequest, "invalid_grant", "refresh token is invalid or expired")
			return
		}
		delete(s.state.Tokens, key) // rotation
	default:
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type", "use authorization_code or refresh_token")
		return
	}
	resp, err := s.issueTokensLocked(clientID)
	if err != nil {
		oauthError(w, http.StatusInternalServerError, "server_error", "could not save tokens")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}
