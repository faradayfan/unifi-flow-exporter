package unifi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	defaultTimeout  = 30 * time.Second
	defaultPageSize = 1000
	maxErrBody      = 512
	maxRespBody     = 128 << 20
)

// Client is a read-only UniFi gateway client. It is safe for concurrent use.
type Client struct {
	cfg  Config
	http *http.Client
	base string

	mu       sync.Mutex
	loggedIn bool
	csrf     string
}

// New builds a Client. It does not contact the gateway.
func New(cfg Config) (*Client, error) {
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || u.Host == "" {
		return nil, errors.New("unifi: base URL must look like https://host")
	}
	// Credentials are sent to this URL: only https is allowed, with no opt-out.
	if u.Scheme != "https" {
		return nil, errors.New("unifi: base URL must use https (the password or API key would travel in clear text)")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultTimeout
	}
	if strings.Trim(u.Path, "/") != "" {
		return nil, errors.New("unifi: --unifi-url must not contain a path: give only the address (https://host:port) and set --unifi-path-prefix for a path in front of the API")
	}
	if cfg.APIKey != "" && (cfg.Username != "" || cfg.Password != "") {
		return nil, errors.New("unifi: an API key cannot be combined with a user name or password")
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	cfg.PathPrefix = strings.TrimRight(cfg.PathPrefix, "/")
	if cfg.PathPrefix != "" && !strings.HasPrefix(cfg.PathPrefix, "/") {
		cfg.PathPrefix = "/" + cfg.PathPrefix
	}
	tlsCfg, err := newTLSConfig(cfg)
	if err != nil {
		return nil, err
	}
	// In key mode there is no session: no cookie jar, so a Set-Cookie from the
	// gateway is never replayed.
	var jar http.CookieJar
	if cfg.APIKey == "" {
		jar, err = cookiejar.New(nil)
		if err != nil {
			return nil, err
		}
	}
	return &Client{
		cfg:  cfg,
		base: cfg.BaseURL,
		http: &http.Client{
			Jar:     jar,
			Timeout: cfg.Timeout,
			// Never follow redirects: the client sends only its three POSTs, and a
			// 307/308 would replay the credentials (or the API key) to another host.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport:     &allowTransport{prefix: cfg.PathPrefix, host: u.Host, keyMode: cfg.APIKey != "", next: &http.Transport{TLSClientConfig: tlsCfg}},
		},
	}, nil
}

type flowRequest struct {
	From        int64    `json:"timestampFrom,omitempty"`
	To          int64    `json:"timestampTo,omitempty"`
	PageNumber  int      `json:"pageNumber"`
	PageSize    int      `json:"pageSize"`
	Actions     []string `json:"action,omitempty"`
	Risks       []string `json:"risk,omitempty"`
	Directions  []string `json:"direction,omitempty"`
	PolicyTypes []string `json:"policy_type,omitempty"`
}

// Flows fetches one page of flows. A 401 or 403 on the flow request (an
// expired session, a stale CSRF token) triggers one fresh login and one repeat
// of the request; a second 401 or 403 is ErrAuth. A 429 is ErrAuth too, so the
// caller backs off, but keeps the session.
//
// A login that returns no CSRF token is accepted, since a controller may not
// use one; if the requests that follow are refused, the error says so.
func (c *Client) Flows(ctx context.Context, site string, q Query) (Page, error) {
	if site == "" {
		return Page{}, errors.New("unifi: the site must not be empty")
	}
	req := flowRequest{
		PageNumber: q.PageNumber, PageSize: q.PageSize,
		Actions: q.Actions, Risks: q.Risks, Directions: q.Directions, PolicyTypes: q.PolicyTypes,
	}
	if req.PageSize <= 0 {
		req.PageSize = defaultPageSize
	}
	if !q.From.IsZero() {
		req.From = q.From.UnixMilli()
	}
	if !q.To.IsZero() {
		req.To = q.To.UnixMilli()
	}
	body, err := json.Marshal(req)
	if err != nil {
		return Page{}, err
	}
	path := c.cfg.PathPrefix + "/v2/api/site/" + url.PathEscape(site) + "/traffic-flows"

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.cfg.APIKey != "" {
		// The key travels with the request: no login, session or CSRF token.
		status, raw, err := c.post(ctx, path, body)
		if err != nil {
			return Page{}, err
		}
		switch status {
		case http.StatusUnauthorized, http.StatusForbidden:
			return Page{}, fmt.Errorf("%w: gateway refused the API key (HTTP %d)", ErrAuth, status)
		case http.StatusTooManyRequests:
			// Joins the 401/403 back-off, like a rate-limited login.
			return Page{}, fmt.Errorf("%w: gateway rate-limited the request (HTTP 429)", ErrAuth)
		}
		if status != http.StatusOK {
			return Page{}, &APIError{Status: status, Body: truncate(raw)}
		}
		return decodePage(status, raw)
	}

	if !c.loggedIn {
		if err := c.login(ctx); err != nil {
			return Page{}, err
		}
	}
	status, raw, err := c.post(ctx, path, body)
	if err != nil {
		return Page{}, err
	}
	if sessionRefused(status) {
		c.loggedIn = false
		if err := c.login(ctx); err != nil {
			return Page{}, err
		}
		status, raw, err = c.post(ctx, path, body)
		if err != nil {
			return Page{}, err
		}
		if sessionRefused(status) {
			c.loggedIn = false
			if c.csrf == "" {
				return Page{}, fmt.Errorf("%w: gateway refused the session after a new login (HTTP %d); the login returned no CSRF token", ErrAuth, status)
			}
			return Page{}, fmt.Errorf("%w: gateway refused the session after a new login (HTTP %d)", ErrAuth, status)
		}
	}
	if status == http.StatusTooManyRequests {
		// Joins the 401/403 back-off, like a rate-limited login. The session is
		// kept: a rate limit says nothing about the login.
		return Page{}, fmt.Errorf("%w: gateway rate-limited the request (HTTP 429)", ErrAuth)
	}
	if status != http.StatusOK {
		return Page{}, &APIError{Status: status, Body: truncate(raw)}
	}
	return decodePage(status, raw)
}

// sessionRefused reports whether a flow request status means the session or
// its CSRF token is no longer accepted.
func sessionRefused(status int) bool {
	return status == http.StatusUnauthorized || status == http.StatusForbidden
}

// decodePage turns a 200 body into a Page. A body that is not a JSON object
// with a "data" array is an *APIError: reading it as "no flows" would lose
// every record in the window without any signal. The body is never quoted.
func decodePage(status int, raw []byte) (Page, error) {
	unexpected := &APIError{Status: status, Msg: "with an unexpected response shape; the gateway API may have changed"}
	var env wireEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return Page{}, unexpected
	}
	var data []json.RawMessage
	if d := bytes.TrimSpace(env.Data); len(d) == 0 || d[0] != '[' || json.Unmarshal(d, &data) != nil {
		return Page{}, unexpected
	}
	p := Page{HasNext: bool(env.HasNext), OrMore: bool(env.OrMore), Total: int(env.TotalCount)}
	for _, rec := range data {
		var w wireFlow
		if err := json.Unmarshal(rec, &w); err != nil || w.ID == "" || w.Time <= 0 {
			p.Skipped++
			continue
		}
		p.Flows = append(p.Flows, w.flow())
	}
	return p, nil
}

// login must be called with c.mu held.
func (c *Client) login(ctx context.Context) error {
	body, err := json.Marshal(map[string]any{
		"username": c.cfg.Username, "password": c.cfg.Password, "remember": false,
	})
	if err != nil {
		return err
	}
	c.csrf = ""
	resp, err := c.do(ctx, "/api/auth/login", body)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrBody+1))
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return fmt.Errorf("%w: gateway refused the username or password (HTTP %d)", ErrAuth, resp.StatusCode)
	case resp.StatusCode == http.StatusTooManyRequests:
		// Joins the 401/403 back-off: a rate-limited login must not be retried every poll.
		return fmt.Errorf("%w: gateway rate-limited the login (HTTP 429)", ErrAuth)
	case resp.StatusCode != http.StatusOK:
		return &APIError{Status: resp.StatusCode, Body: truncate(raw)}
	}
	c.csrf = resp.Header.Get("X-Csrf-Token")
	if c.csrf == "" {
		c.csrf = resp.Header.Get("X-Updated-Csrf-Token")
	}
	c.loggedIn = true
	return nil
}

// post sends an authenticated POST and returns status and body.
func (c *Client) post(ctx context.Context, path string, body []byte) (int, []byte, error) {
	resp, err := c.do(ctx, path, body)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if t := resp.Header.Get("X-Updated-Csrf-Token"); t != "" && c.cfg.APIKey == "" {
		c.csrf = t
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxRespBody))
	if err != nil {
		return 0, nil, fmt.Errorf("unifi: reading response: %w", err)
	}
	return resp.StatusCode, raw, nil
}

func (c *Client) do(ctx context.Context, path string, body []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if c.cfg.APIKey != "" {
		req.Header.Set("X-API-KEY", c.cfg.APIKey)
	} else if c.csrf != "" {
		req.Header.Set("X-Csrf-Token", c.csrf)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, explain(err)
	}
	return resp, nil
}

var siteName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// ValidSite reports whether s is usable as the site segment of the API path:
// letters, digits, underscore and hyphen only.
func ValidSite(s string) bool { return siteName.MatchString(s) }

// allowTransport enforces the read-only guarantee: it refuses, without sending
// anything, every request that is not a POST to exactly the login path, the
// logout path or the traffic-flows path of one site under the configured prefix.
// With an API key (keyMode) the login and logout paths are refused too, so the
// key header can only ever go to the traffic-flows path of the gateway.
type allowTransport struct {
	prefix  string // normalised: "" or "/something"
	host    string
	keyMode bool
	next    http.RoundTripper
}

func (t *allowTransport) allowed(req *http.Request) bool {
	if req.Method != http.MethodPost || req.URL == nil || req.URL.Opaque != "" || req.URL.Host != t.host || (req.Host != "" && req.Host != t.host) || req.URL.RawQuery != "" || req.URL.ForceQuery || req.URL.Fragment != "" {
		return false
	}
	switch p := req.URL.EscapedPath(); p {
	case "/api/auth/login", "/api/auth/logout":
		return !t.keyMode
	default:
		const lead, tail = "/v2/api/site/", "/traffic-flows"
		site, ok := strings.CutPrefix(p, t.prefix+lead)
		if !ok {
			return false
		}
		site, ok = strings.CutSuffix(site, tail)
		return ok && ValidSite(site)
	}
}

func (t *allowTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !t.allowed(req) {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, fmt.Errorf("unifi: refusing %s %s: the exporter is read-only and sends only the traffic-flows request (and, with a user name and password, the login and logout requests)", req.Method, req.URL.EscapedPath())
	}
	return t.next.RoundTrip(req)
}

// explain adds a hint to certificate errors.
func explain(err error) error {
	var unknown x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var host x509.HostnameError
	if errors.As(err, &unknown) || errors.As(err, &invalid) || errors.As(err, &host) {
		return fmt.Errorf("%w (the gateway certificate is not trusted: set --unifi-cert-fingerprint to the gateway certificate's SHA-256 fingerprint (recommended), or set --unifi-ca-file to the CA certificate, with --unifi-server-name when the certificate names a different host than the URL; --unifi-insecure-skip-verify also works but is unsafe)", err)
	}
	return err
}

// Close logs out. It is safe when never logged in.
func (c *Client) Close(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.loggedIn {
		return nil
	}
	c.loggedIn = false
	resp, err := c.do(ctx, "/api/auth/logout", []byte("{}"))
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrBody+1))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 || resp.StatusCode == http.StatusUnauthorized {
		return nil
	}
	return &APIError{Status: resp.StatusCode, Body: truncate(raw)}
}

func truncate(b []byte) string {
	if len(b) > maxErrBody {
		b = b[:maxErrBody]
	}
	return string(b)
}

// ParseFingerprint decodes a SHA-256 certificate fingerprint written as 64 hex
// digits, with or without colons, in either case.
func ParseFingerprint(s string) ([]byte, error) {
	h := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), ":", ""))
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != sha256.Size {
		return nil, errors.New("unifi: the certificate fingerprint option must be a SHA-256 value: 64 hex digits, colons optional")
	}
	return b, nil
}

// newTLSConfig builds the TLS settings: system roots, a CA file, a server name
// override, a certificate pin, or (opt-in) no verification.
func newTLSConfig(cfg Config) (*tls.Config, error) {
	if cfg.InsecureSkipVerify && (cfg.CAFile != "" || cfg.CertFingerprint != "") {
		return nil, errors.New("unifi: the insecure-skip-verify option cannot be combined with the CA file or certificate fingerprint option")
	}
	if cfg.CertFingerprint != "" && cfg.CAFile != "" {
		return nil, errors.New("unifi: the CA file and certificate fingerprint options cannot be combined")
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: cfg.InsecureSkipVerify, ServerName: cfg.ServerName} //nolint:gosec // opt-in for self-signed gateways
	if cfg.CertFingerprint != "" {
		want, err := ParseFingerprint(cfg.CertFingerprint)
		if err != nil {
			return nil, err
		}
		// The pin replaces chain and name verification: accept the connection
		// only when the leaf certificate is exactly the pinned one. It is
		// checked in VerifyConnection, which also runs on resumed sessions.
		tlsCfg.InsecureSkipVerify = true //nolint:gosec // verification is replaced by VerifyConnection below
		tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("unifi: the gateway presented no certificate")
			}
			got := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if !bytes.Equal(got[:], want) {
				return fmt.Errorf("unifi: the gateway certificate does not match the certificate fingerprint option (it presented %s)", hex.EncodeToString(got[:]))
			}
			return nil
		}
	}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("unifi: reading the CA file given in --unifi-ca-file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("unifi: the CA file given in --unifi-ca-file contains no PEM certificate")
		}
		tlsCfg.RootCAs = pool
	}
	return tlsCfg, nil
}
