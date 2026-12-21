package unifi_test

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faradayfan/unifi-flow-exporter/internal/fakegw"
	"github.com/faradayfan/unifi-flow-exporter/internal/unifi"
)

const (
	testUser = "example-user"
	testPass = "example-pass-3141"
	site     = "default"
)

var base = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func newClient(t *testing.T, s *fakegw.Server, mod func(*unifi.Config)) *unifi.Client {
	t.Helper()
	s.SetCredentials(testUser, testPass)
	cfg := unifi.Config{
		BaseURL: s.URL, PathPrefix: "/proxy/network",
		Username: testUser, Password: testPass, InsecureSkipVerify: true,
	}
	if mod != nil {
		mod(&cfg)
	}
	c, err := unifi.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	return c
}

func count(reqs []string, want string) int {
	n := 0
	for _, r := range reqs {
		if r == want {
			n++
		}
	}
	return n
}

func TestFlowsLogsInAndReturnsFlows(t *testing.T) {
	s := fakegw.New(t)
	f1 := fakegw.NewFlow("id-1", base, 1)
	f2 := fakegw.NewFlow("id-2", base.Add(time.Minute), 4)
	f3 := fakegw.NewFlow("id-3", base.Add(2*time.Minute), 2)
	s.Put(f1, f2, f3)
	c := newClient(t, s, nil)

	page, err := c.Flows(context.Background(), site, unifi.Query{PageSize: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Flows) != 3 || page.Total != 3 || page.HasNext || page.OrMore || page.Skipped != 0 {
		t.Fatalf("page = %+v", page)
	}
	if page.Flows[0].ID != "id-3" || page.Flows[1].ID != "id-2" || page.Flows[2].ID != "id-1" {
		t.Fatalf("not newest first: %s %s %s", page.Flows[0].ID, page.Flows[1].ID, page.Flows[2].ID)
	}
	if !reflect.DeepEqual(page.Flows[1], f2) {
		t.Fatalf("round trip mismatch:\n got %+v\nwant %+v", page.Flows[1], f2)
	}
	if count(s.Requests(), "POST /api/auth/login") != 1 {
		t.Fatalf("requests = %v", s.Requests())
	}
}

func TestFlowsSendsFiltersAndWindow(t *testing.T) {
	s := fakegw.New(t)
	blocked := fakegw.NewFlow("blocked-in", base, 1)
	blocked.Action = "blocked"
	allowed := fakegw.NewFlow("allowed-in", base, 1)
	allowed.Action = "allowed"
	early := fakegw.NewFlow("blocked-early", base.Add(-time.Hour), 1)
	early.Action = "blocked"
	late := fakegw.NewFlow("blocked-late", base.Add(time.Hour), 1)
	late.Action = "blocked"
	s.Put(blocked, allowed, early, late)
	c := newClient(t, s, nil)

	page, err := c.Flows(context.Background(), site, unifi.Query{
		From: base.Add(-time.Minute), To: base.Add(time.Minute), PageSize: 10,
		Actions: []string{"blocked"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Flows) != 1 || page.Flows[0].ID != "blocked-in" {
		t.Fatalf("flows = %+v", page.Flows)
	}
}

func TestFlowsPaging(t *testing.T) {
	s := fakegw.New(t)
	for i := 0; i < 2500; i++ {
		s.Put(fakegw.NewFlow(fmt.Sprintf("id-%04d", i), base.Add(time.Duration(i)*time.Second), 1))
	}
	c := newClient(t, s, nil)
	seen := map[string]bool{}
	for p := 0; p < 3; p++ {
		page, err := c.Flows(context.Background(), site, unifi.Query{PageNumber: p, PageSize: 1000})
		if err != nil {
			t.Fatal(err)
		}
		wantLen, wantNext := 1000, true
		if p == 2 {
			wantLen, wantNext = 500, false
		}
		if len(page.Flows) != wantLen || page.HasNext != wantNext || page.Total != 2500 {
			t.Fatalf("page %d: len %d next %v total %d", p, len(page.Flows), page.HasNext, page.Total)
		}
		for _, f := range page.Flows {
			seen[f.ID] = true
		}
	}
	if len(seen) != 2500 {
		t.Fatalf("distinct flows = %d", len(seen))
	}
}

func TestOrMoreWhenCapped(t *testing.T) {
	s := fakegw.New(t)
	s.SetCap(100)
	for i := 0; i < 150; i++ {
		s.Put(fakegw.NewFlow(fmt.Sprintf("id-%03d", i), base.Add(time.Duration(i)*time.Second), 1))
	}
	c := newClient(t, s, nil)
	page, err := c.Flows(context.Background(), site, unifi.Query{PageSize: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if !page.OrMore || page.Total != 100 || len(page.Flows) != 100 {
		t.Fatalf("page: orMore %v total %d len %d", page.OrMore, page.Total, len(page.Flows))
	}
}

func TestReloginOnce(t *testing.T) {
	s := fakegw.New(t)
	s.Put(fakegw.NewFlow("id-1", base, 1))
	c := newClient(t, s, nil)
	if _, err := c.Flows(context.Background(), site, unifi.Query{PageSize: 10}); err != nil {
		t.Fatal(err)
	}
	s.ExpireSessions()
	page, err := c.Flows(context.Background(), site, unifi.Query{PageSize: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Flows) != 1 {
		t.Fatalf("flows = %d", len(page.Flows))
	}
	if n := count(s.Requests(), "POST /api/auth/login"); n != 2 {
		t.Fatalf("logins = %d, want 2 (one initial, one re-login): %v", n, s.Requests())
	}
}

// A 403 on the flow request (for example a stale CSRF token) is repaired like
// a 401: one new login and one repeat of the request (#4).
func TestReloginAfter403(t *testing.T) {
	s := fakegw.New(t)
	s.Put(fakegw.NewFlow("id-1", base, 1))
	c := newClient(t, s, nil)
	if _, err := c.Flows(context.Background(), site, unifi.Query{PageSize: 10}); err != nil {
		t.Fatal(err)
	}
	s.FailNext(1, http.StatusForbidden)
	page, err := c.Flows(context.Background(), site, unifi.Query{PageSize: 10})
	if err != nil {
		t.Fatalf("err = %v, want the request repeated after a new login", err)
	}
	if len(page.Flows) != 1 {
		t.Fatalf("flows = %d", len(page.Flows))
	}
	if n := count(s.Requests(), "POST /api/auth/login"); n != 2 {
		t.Fatalf("logins = %d, want 2 (one initial, one after the 403): %v", n, s.Requests())
	}
}

// A 403 that survives the new login is an auth error, so it joins the
// back-off, and the session is dropped so the next call logs in again (#4).
func TestRepeated403AfterLoginIsErrAuth(t *testing.T) {
	s := fakegw.New(t)
	c := newClient(t, s, nil)
	s.FailNext(2, http.StatusForbidden)
	_, err := c.Flows(context.Background(), site, unifi.Query{PageSize: 10})
	if !errors.Is(err, unifi.ErrAuth) {
		t.Fatalf("err = %v, want ErrAuth", err)
	}
	if n := count(s.Requests(), "POST /api/auth/login"); n != 2 {
		t.Fatalf("logins = %d, want 2: %v", n, s.Requests())
	}
	if _, err := c.Flows(context.Background(), site, unifi.Query{PageSize: 10}); err != nil {
		t.Fatal(err)
	}
	if n := count(s.Requests(), "POST /api/auth/login"); n != 3 {
		t.Fatalf("logins = %d, want 3: the failed session must not be reused", n)
	}
}

// A 429 on the flow request joins the back-off (ErrAuth) but keeps the
// session: a rate limit says nothing about the login (#4).
func TestFlow429IsErrAuthAndKeepsSession(t *testing.T) {
	s := fakegw.New(t)
	c := newClient(t, s, nil)
	if _, err := c.Flows(context.Background(), site, unifi.Query{PageSize: 10}); err != nil {
		t.Fatal(err)
	}
	s.FailNext(1, http.StatusTooManyRequests)
	_, err := c.Flows(context.Background(), site, unifi.Query{PageSize: 10})
	if !errors.Is(err, unifi.ErrAuth) || !strings.Contains(err.Error(), "429") {
		t.Fatalf("err = %v, want ErrAuth naming HTTP 429", err)
	}
	if _, err := c.Flows(context.Background(), site, unifi.Query{PageSize: 10}); err != nil {
		t.Fatal(err)
	}
	if n := count(s.Requests(), "POST /api/auth/login"); n != 1 {
		t.Fatalf("logins = %d, want 1: a 429 must not cost a new login", n)
	}
}

// A login without a CSRF token is accepted (a controller may not use one),
// but when the requests that follow are refused the error says why (#4).
func TestLoginWithoutCSRFTokenIsNamedWhenRefused(t *testing.T) {
	var logins atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/auth/login" {
			logins.Add(1)
			return // 200, no X-Csrf-Token
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	c, err := unifi.New(unifi.Config{BaseURL: srv.URL, Username: testUser, Password: testPass, InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Flows(context.Background(), site, unifi.Query{})
	if !errors.Is(err, unifi.ErrAuth) || !strings.Contains(err.Error(), "no CSRF token") {
		t.Fatalf("err = %v, want ErrAuth naming the missing CSRF token", err)
	}
	if n := logins.Load(); n != 2 {
		t.Fatalf("logins = %d, want 2", n)
	}
}

func TestSecond401IsErrAuth(t *testing.T) {
	s := fakegw.New(t)
	c := newClient(t, s, func(cfg *unifi.Config) { cfg.Password = "wrong-password-xyz" })
	_, err := c.Flows(context.Background(), site, unifi.Query{PageSize: 10})
	if !errors.Is(err, unifi.ErrAuth) {
		t.Fatalf("err = %v, want ErrAuth", err)
	}
	if n := count(s.Requests(), "POST /api/auth/login"); n > 2 {
		t.Fatalf("login attempts = %d", n)
	}
	for _, secret := range []string{"wrong-password-xyz", testUser} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error leaks credential %q: %v", secret, err)
		}
	}
}

// A gateway that logs in fine but always answers 401 to the flow request.
func TestRepeated401AfterLoginIsErrAuth(t *testing.T) {
	logins := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/auth/login" {
			logins++
			w.Header().Set("X-Csrf-Token", "token")
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	c, err := unifi.New(unifi.Config{BaseURL: srv.URL, Username: testUser, Password: testPass, InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Flows(context.Background(), site, unifi.Query{}); !errors.Is(err, unifi.ErrAuth) {
		t.Fatalf("err = %v, want ErrAuth", err)
	}
	if logins != 2 {
		t.Fatalf("logins = %d, want 2", logins)
	}
}

func TestAPIErrorCarriesStatus(t *testing.T) {
	s := fakegw.New(t)
	c := newClient(t, s, nil)
	s.FailNext(1, 500)
	_, err := c.Flows(context.Background(), site, unifi.Query{PageSize: 10})
	var ae *unifi.APIError
	if !errors.As(err, &ae) || ae.Status != 500 {
		t.Fatalf("err = %v, want *APIError 500", err)
	}
	if len(ae.Body) > 512 {
		t.Fatalf("body not truncated: %d", len(ae.Body))
	}
}

// rawServer serves a fixed JSON body for the flow request, after a login.
func rawServer(t *testing.T, body string) *unifi.Client {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/auth/login" {
			w.Header().Set("X-Csrf-Token", "token")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	c, err := unifi.New(unifi.Config{BaseURL: srv.URL, Username: testUser, Password: testPass, InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestUnknownAndMissingFieldsDecode(t *testing.T) {
	c := rawServer(t, `{"data":[{
		"id":"rec-1","time":1796126400000,"action":"blocked","risk":"low","direction":"incoming",
		"protocol":"TCP","future_field":{"a":[1,2]},"next_ai":[],
		"source":{"id":"s","ip":"192.0.2.10","port":"443","client_fingerprint":{"x":1},"surprise":true},
		"destination":{"id":"d","ip":"198.51.100.5","port":80,"domains":"not-a-list"},
		"traffic_data":{"bytes_total":"1200","packets_total":12.0},
		"policies":[{"name":"p","type":"PROTECTION","internal_type":"REGION_BLOCKING"},"junk"],
		"application":{"app":42,"cat":"7"}
	}],"has_next":"false","or_more":false,"total_element_count":"1","extra":1}`)
	page, err := c.Flows(context.Background(), site, unifi.Query{})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Flows) != 1 || page.Skipped != 0 || page.Total != 1 {
		t.Fatalf("page = %+v", page)
	}
	f := page.Flows[0]
	if f.Service != "" || !f.End.IsZero() || !f.Start.IsZero() || f.Count != 0 || f.DurationMS != 0 {
		t.Fatalf("absent fields not zero: %+v", f)
	}
	if f.Source.Port != 443 || f.Destination.Port != 80 || len(f.Destination.Domains) != 0 {
		t.Fatalf("endpoints = %+v / %+v", f.Source, f.Destination)
	}
	if f.BytesTotal != 1200 || f.PacketsTotal != 12 || f.App != "42" || f.AppCategory != "7" {
		t.Fatalf("flow = %+v", f)
	}
	if !f.Time.Equal(time.UnixMilli(1796126400000)) || f.Time.Location() != time.UTC {
		t.Fatalf("time = %v", f.Time)
	}
	if len(f.Policies) != 2 || f.Policies[0].Name != "p" {
		t.Fatalf("policies = %+v", f.Policies)
	}
}

func TestRecordWithoutIDIsDropped(t *testing.T) {
	c := rawServer(t, `{"data":[
		{"time":1796126400000,"action":"blocked"},
		{"id":"no-time","action":"blocked"},
		{"id":"ok","time":1796126400000,"action":"blocked"},
		42
	],"has_next":false}`)
	page, err := c.Flows(context.Background(), site, unifi.Query{})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Flows) != 1 || page.Flows[0].ID != "ok" || page.Skipped != 3 {
		t.Fatalf("page = %+v", page)
	}
}

func TestCAFileVerifies(t *testing.T) {
	s := fakegw.New(t)
	s.SetCredentials(testUser, testPass)
	s.Put(fakegw.NewFlow("id-1", base, 1))
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, s.CACertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	good, err := unifi.New(unifi.Config{BaseURL: s.URL, PathPrefix: "/proxy/network", Username: testUser, Password: testPass, CAFile: caPath})
	if err != nil {
		t.Fatal(err)
	}
	if page, err := good.Flows(context.Background(), site, unifi.Query{PageSize: 10}); err != nil || len(page.Flows) != 1 {
		t.Fatalf("with CA: %v %+v", err, page)
	}

	bad, err := unifi.New(unifi.Config{BaseURL: s.URL, PathPrefix: "/proxy/network", Username: testUser, Password: testPass})
	if err != nil {
		t.Fatal(err)
	}
	_, err = bad.Flows(context.Background(), site, unifi.Query{PageSize: 10})
	var unknown x509.UnknownAuthorityError
	if !errors.As(err, &unknown) {
		t.Fatalf("err = %v, want x509 unknown authority", err)
	}
	if !strings.Contains(err.Error(), "--unifi-ca-file") {
		t.Fatalf("error does not mention the CA option: %v", err)
	}
	if strings.Contains(err.Error(), testPass) {
		t.Fatal("error leaks password")
	}
}

func TestOnlyAllowedRequests(t *testing.T) {
	s := fakegw.New(t)
	s.Put(fakegw.NewFlow("id-1", base, 1))
	c := newClient(t, s, nil)
	ctx := context.Background()
	_, _ = c.Flows(ctx, site, unifi.Query{PageSize: 10})
	s.ExpireSessions()
	_, _ = c.Flows(ctx, site, unifi.Query{PageSize: 10})
	s.FailNext(1, 500)
	_, _ = c.Flows(ctx, site, unifi.Query{PageSize: 10})
	_ = c.Close(ctx)
	allowed := map[string]bool{
		"POST /api/auth/login":                                  true,
		"POST /api/auth/logout":                                 true,
		"POST /proxy/network/v2/api/site/default/traffic-flows": true,
	}
	reqs := s.Requests()
	if len(reqs) == 0 {
		t.Fatal("no requests recorded")
	}
	for _, r := range reqs {
		if !allowed[r] {
			t.Errorf("unexpected request %q", r)
		}
	}
}

func TestCloseLogsOut(t *testing.T) {
	s := fakegw.New(t)
	c := newClient(t, s, nil)
	if err := c.Close(context.Background()); err != nil {
		t.Fatalf("Close before login: %v", err)
	}
	if len(s.Requests()) != 0 {
		t.Fatalf("Close before login sent %v", s.Requests())
	}
	if _, err := c.Flows(context.Background(), site, unifi.Query{PageSize: 10}); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if count(s.Requests(), "POST /api/auth/logout") != 1 {
		t.Fatalf("requests = %v", s.Requests())
	}
}

func TestIPSAndNetworksDecode(t *testing.T) {
	s := fakegw.New(t)
	f := fakegw.NewFlow("ips-1", base, 3)
	f.IPS = &unifi.IPS{
		Signature: "EXAMPLE sig", SignatureClass: "trojan-activity", CategoryName: "Example Category",
		Description: "invented description", SignatureID: 2000001, SessionID: 99,
		RelevantCVE: "CVE-0000-0000", AffectedProduct: "example-product", PotentialRisk: "Medium",
		AdvancedInformation: "invented", EnhancedDetection: true,
	}
	f.InNetworkID, f.InNetworkName = "net-in", "Example LAN"
	f.OutNetworkID, f.OutNetworkName = "net-out", "Example WAN"
	f.BytesRx, f.BytesTx, f.PacketsRx, f.PacketsTx = 100, 200, 3, 4
	s.Put(f)
	c := newClient(t, s, nil)
	page, err := c.Flows(context.Background(), site, unifi.Query{PageSize: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Flows) != 1 {
		t.Fatalf("flows = %d", len(page.Flows))
	}
	got := page.Flows[0]
	if got.IPS == nil || !reflect.DeepEqual(*got.IPS, *f.IPS) {
		t.Fatalf("ips = %+v, want %+v", got.IPS, f.IPS)
	}
	if got.InNetworkName != "Example LAN" || got.OutNetworkName != "Example WAN" ||
		got.InNetworkID != "net-in" || got.OutNetworkID != "net-out" {
		t.Fatalf("networks = %+v", got)
	}
	if got.BytesRx != 100 || got.BytesTx != 200 || got.PacketsRx != 3 || got.PacketsTx != 4 {
		t.Fatalf("rx/tx = %+v", got)
	}
}

// recorder is a plain HTTP server that records every request it receives.
type recorder struct {
	srv    *httptest.Server
	mu     sync.Mutex
	reqs   []string
	bodies []string
}

func newRecorder(t *testing.T, h func(w http.ResponseWriter, r *http.Request)) *recorder {
	t.Helper()
	rec := &recorder{}
	rec.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		rec.mu.Lock()
		rec.reqs = append(rec.reqs, r.Method+" "+r.URL.Path)
		rec.bodies = append(rec.bodies, string(b))
		rec.mu.Unlock()
		h(w, r)
	}))
	t.Cleanup(rec.srv.Close)
	return rec
}

func (r *recorder) requests() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.reqs...)
}

func redirectClient(t *testing.T, baseURL string) *unifi.Client {
	t.Helper()
	c, err := unifi.New(unifi.Config{BaseURL: baseURL, PathPrefix: "/proxy/network", Username: testUser, Password: testPass, InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func assertAPIStatus(t *testing.T, err error, status int) {
	t.Helper()
	var ae *unifi.APIError
	if !errors.As(err, &ae) || ae.Status != status {
		t.Fatalf("err = %v, want *APIError with status %d", err, status)
	}
	if errors.Is(err, unifi.ErrAuth) {
		t.Fatalf("redirect reported as ErrAuth: %v", err)
	}
}

func TestLoginRedirect302IsAPIErrorNotFollowed(t *testing.T) {
	target := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {})
	gw := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.srv.URL+"/other", http.StatusFound)
	})
	c := redirectClient(t, gw.srv.URL)
	_, err := c.Flows(context.Background(), site, unifi.Query{})
	assertAPIStatus(t, err, http.StatusFound)
	if got := target.requests(); len(got) != 0 {
		t.Fatalf("redirect target received %v", got)
	}
	if got := gw.requests(); len(got) != 1 || got[0] != "POST /api/auth/login" {
		t.Fatalf("gateway requests = %v", got)
	}
}

func TestLoginRedirect307DoesNotReplayCredentials(t *testing.T) {
	target := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {})
	gw := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.srv.URL+"/api/auth/login", http.StatusTemporaryRedirect)
	})
	c := redirectClient(t, gw.srv.URL)
	_, err := c.Flows(context.Background(), site, unifi.Query{})
	assertAPIStatus(t, err, http.StatusTemporaryRedirect)
	target.mu.Lock()
	defer target.mu.Unlock()
	if len(target.reqs) != 0 || len(target.bodies) != 0 {
		t.Fatalf("second server received requests %v bodies %v", target.reqs, target.bodies)
	}
}

func TestFlowsRedirectAfterLoginIsAPIError(t *testing.T) {
	target := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {})
	gw := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/auth/login" {
			w.Header().Set("X-Csrf-Token", "token")
			return
		}
		http.Redirect(w, r, target.srv.URL+"/other", http.StatusFound)
	})
	c := redirectClient(t, gw.srv.URL)
	_, err := c.Flows(context.Background(), site, unifi.Query{})
	assertAPIStatus(t, err, http.StatusFound)
	if got := target.requests(); len(got) != 0 {
		t.Fatalf("redirect target received %v", got)
	}
	allowed := map[string]bool{
		"POST /api/auth/login": true, "POST /api/auth/logout": true,
		"POST /proxy/network/v2/api/site/default/traffic-flows": true,
	}
	for _, r := range gw.requests() {
		if !allowed[r] {
			t.Errorf("unexpected request %q", r)
		}
	}
}

func TestLogoutRedirectIsNotFollowed(t *testing.T) {
	target := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {})
	gw := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/auth/logout" {
			http.Redirect(w, r, target.srv.URL+"/other", http.StatusFound)
			return
		}
		w.Header().Set("X-Csrf-Token", "token")
		_, _ = w.Write([]byte(`{"data":[]}`))
	})
	c := redirectClient(t, gw.srv.URL)
	if _, err := c.Flows(context.Background(), site, unifi.Query{}); err != nil {
		t.Fatal(err)
	}
	assertAPIStatus(t, c.Close(context.Background()), http.StatusFound)
	if got := target.requests(); len(got) != 0 {
		t.Fatalf("redirect target received %v", got)
	}
}

func writeCA(t *testing.T, s *fakegw.Server) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(p, s.CACertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func leafFingerprint(t *testing.T, s *fakegw.Server) string {
	t.Helper()
	block, _ := pem.Decode(s.CACertPEM())
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:])
}

func TestServerNameVerifies(t *testing.T) {
	s := fakegw.New(t)
	s.SetCredentials(testUser, testPass)
	s.Put(fakegw.NewFlow("id-1", base, 1))
	ca := writeCA(t, s)

	// The fake's certificate is for 127.0.0.1 and example.com; connect by IP
	// address but check the name example.com.
	good, err := unifi.New(unifi.Config{BaseURL: s.URL, PathPrefix: "/proxy/network", Username: testUser, Password: testPass, CAFile: ca, ServerName: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if page, err := good.Flows(context.Background(), site, unifi.Query{PageSize: 10}); err != nil || len(page.Flows) != 1 {
		t.Fatalf("right name: %v %+v", err, page)
	}

	bad, err := unifi.New(unifi.Config{BaseURL: s.URL, PathPrefix: "/proxy/network", Username: testUser, Password: testPass, CAFile: ca, ServerName: "other.example.net"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = bad.Flows(context.Background(), site, unifi.Query{PageSize: 10})
	var host x509.HostnameError
	if !errors.As(err, &host) {
		t.Fatalf("err = %v, want x509 hostname error", err)
	}
}

func TestFingerprintPinAccepts(t *testing.T) {
	s := fakegw.New(t)
	s.SetCredentials(testUser, testPass)
	s.Put(fakegw.NewFlow("id-1", base, 1))
	fp := strings.ToUpper(leafFingerprint(t, s))
	c, err := unifi.New(unifi.Config{BaseURL: s.URL, PathPrefix: "/proxy/network", Username: testUser, Password: testPass, CertFingerprint: fp})
	if err != nil {
		t.Fatal(err)
	}
	if page, err := c.Flows(context.Background(), site, unifi.Query{PageSize: 10}); err != nil || len(page.Flows) != 1 {
		t.Fatalf("pinned: %v %+v", err, page)
	}
}

func TestFingerprintPinRejects(t *testing.T) {
	s := fakegw.New(t)
	s.SetCredentials(testUser, testPass)
	other := strings.Repeat("ab", 32)
	c, err := unifi.New(unifi.Config{BaseURL: s.URL, PathPrefix: "/proxy/network", Username: testUser, Password: testPass, CertFingerprint: other})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Flows(context.Background(), site, unifi.Query{PageSize: 10})
	if err == nil {
		t.Fatal("expected an error")
	}
	if !strings.Contains(err.Error(), "fingerprint") {
		t.Fatalf("error does not name the fingerprint option: %v", err)
	}
	if strings.Contains(err.Error(), testPass) {
		t.Fatal("error leaks password")
	}
	if reqs := s.Requests(); len(reqs) != 0 {
		t.Fatalf("requests reached the server: %v", reqs)
	}
}

func TestBadFingerprintAndConflictingTLSOptionsRejected(t *testing.T) {
	for name, cfg := range map[string]unifi.Config{
		"short":      {BaseURL: "https://192.0.2.1", CertFingerprint: "abcd"},
		"not hex":    {BaseURL: "https://192.0.2.1", CertFingerprint: strings.Repeat("zz", 32)},
		"skip + pin": {BaseURL: "https://192.0.2.1", CertFingerprint: strings.Repeat("ab", 32), InsecureSkipVerify: true},
		"skip + CA":  {BaseURL: "https://192.0.2.1", CAFile: "/nonexistent", InsecureSkipVerify: true},
		"pin + CA":   {BaseURL: "https://192.0.2.1", CertFingerprint: strings.Repeat("ab", 32), CAFile: "/nonexistent"},
	} {
		if _, err := unifi.New(cfg); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestPrefixAndBaseURLNormalised(t *testing.T) {
	for name, mod := range map[string]func(*unifi.Config, string){
		"trailing slashes": func(c *unifi.Config, u string) { c.BaseURL = u + "//"; c.PathPrefix = "/proxy/network/" },
		"no leading slash": func(c *unifi.Config, u string) { c.BaseURL = u + "/"; c.PathPrefix = "proxy/network" },
	} {
		t.Run(name, func(t *testing.T) {
			s := fakegw.New(t)
			s.Put(fakegw.NewFlow("id-1", base, 1))
			c := newClient(t, s, func(cfg *unifi.Config) { mod(cfg, s.URL) })
			page, err := c.Flows(context.Background(), site, unifi.Query{PageSize: 10})
			if err != nil || len(page.Flows) != 1 {
				t.Fatalf("%v %+v", err, page)
			}
			want := []string{"POST /api/auth/login", "POST /proxy/network/v2/api/site/default/traffic-flows"}
			if got := s.Requests(); !reflect.DeepEqual(got, want) {
				t.Fatalf("requests = %v, want %v", got, want)
			}
		})
	}
}

func TestEmptySiteRejected(t *testing.T) {
	s := fakegw.New(t)
	c := newClient(t, s, nil)
	if _, err := c.Flows(context.Background(), "", unifi.Query{PageSize: 10}); err == nil {
		t.Fatal("expected an error for an empty site")
	}
	if reqs := s.Requests(); len(reqs) != 0 {
		t.Fatalf("requests reached the server: %v", reqs)
	}
}

func TestHTTPBaseURLRejected(t *testing.T) {
	rec := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {})
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("plain-http server received %s %s", r.Method, r.URL.Path)
	}))
	defer plain.Close()
	pin := strings.Repeat("ab", 32)
	for name, cfg := range map[string]unifi.Config{
		"plain":            {BaseURL: plain.URL},
		"with pin":         {BaseURL: plain.URL, CertFingerprint: pin},
		"with insecure":    {BaseURL: plain.URL, InsecureSkipVerify: true},
		"with server name": {BaseURL: plain.URL, ServerName: "example.com"},
		"upper case":       {BaseURL: strings.Replace(plain.URL, "http://", "HTTP://", 1)},
		"no scheme":        {BaseURL: "192.0.2.1"},
		"ftp":              {BaseURL: "ftp://192.0.2.1"},
	} {
		cfg.Username, cfg.Password = testUser, testPass
		c, err := unifi.New(cfg)
		if err == nil {
			_, _ = c.Flows(context.Background(), site, unifi.Query{})
			t.Errorf("%s: unifi.New accepted a non-https URL", name)
			continue
		}
		if !strings.Contains(err.Error(), "https") {
			t.Errorf("%s: error does not say https is required: %v", name, err)
		}
		if strings.Contains(err.Error(), testPass) {
			t.Errorf("%s: error leaks the password", name)
		}
	}
	if got := rec.requests(); len(got) != 0 {
		t.Errorf("requests = %v", got)
	}
}

// An unrecognised 200 body must fail the poll, never read as "no flows".
func TestUnrecognisedResponseShapeIsAPIError(t *testing.T) {
	for name, body := range map[string]string{
		"empty object":  `{}`,
		"error object":  `{"error":"x"}`,
		"null data":     `{"data":null}`,
		"renamed key":   `{"flows":[],"hasNext":true}`,
		"data wrong":    `{"data":"oops"}`,
		"html":          `<html><body>login</body></html>`,
		"json null":     `null`,
		"top-level arr": `[]`,
	} {
		t.Run(name, func(t *testing.T) {
			c := rawServer(t, body)
			_, err := c.Flows(context.Background(), site, unifi.Query{})
			var ae *unifi.APIError
			if !errors.As(err, &ae) || ae.Status != 200 {
				t.Fatalf("err = %v, want *APIError with status 200", err)
			}
			if !strings.Contains(err.Error(), "unexpected response shape") || !strings.Contains(err.Error(), "200") {
				t.Errorf("message = %q", err)
			}
			if strings.Contains(err.Error(), "oops") || strings.Contains(err.Error(), "<html>") || strings.Contains(err.Error(), `"x"`) {
				t.Errorf("message includes the body: %q", err)
			}
		})
	}
}

func TestEmptyDataArrayIsAValidEmptyPage(t *testing.T) {
	c := rawServer(t, `{"data":[]}`)
	page, err := c.Flows(context.Background(), site, unifi.Query{})
	if err != nil || len(page.Flows) != 0 {
		t.Fatalf("page = %+v, err = %v", page, err)
	}
}

func TestUntrustedCertificateHintOrder(t *testing.T) {
	s := fakegw.New(t)
	c := newClient(t, s, func(cfg *unifi.Config) { cfg.InsecureSkipVerify = false })
	_, err := c.Flows(context.Background(), site, unifi.Query{})
	if err == nil {
		t.Fatal("expected a certificate error")
	}
	msg := err.Error()
	fp := strings.Index(msg, "--unifi-cert-fingerprint")
	ca := strings.Index(msg, "--unifi-ca-file")
	sn := strings.Index(msg, "--unifi-server-name")
	skip := strings.Index(msg, "--unifi-insecure-skip-verify")
	if fp < 0 || ca < 0 || sn < 0 || skip < 0 || fp >= ca || ca >= sn || sn >= skip {
		t.Fatalf("hint order wrong (fingerprint %d, ca %d, server name %d, skip %d): %s", fp, ca, sn, skip, msg)
	}
	if !strings.Contains(msg[skip:], "unsafe") && !strings.Contains(msg[:skip], "unsafe") {
		t.Errorf("skip-verify not described as unsafe: %s", msg)
	}
}

func TestCAFileReadErrorNamesTheOption(t *testing.T) {
	_, err := unifi.New(unifi.Config{BaseURL: "https://192.0.2.1", CAFile: filepath.Join(t.TempDir(), "missing.pem")})
	if err == nil || !strings.Contains(err.Error(), "--unifi-ca-file") {
		t.Fatalf("err = %v", err)
	}
}

// The read-only guarantee is enforced by the client's transport, not by its
// callers: anything but a POST to the login, logout or traffic-flows path is
// refused before it is sent.
func TestTransportRefusesEverythingElse(t *testing.T) {
	s := fakegw.New(t)
	c := newClient(t, s, nil)
	rt := c.Transport()
	do := func(method, path string) error {
		req, err := http.NewRequestWithContext(context.Background(), method, s.URL+path, strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := rt.RoundTrip(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}
	for _, r := range []struct{ method, path string }{
		{"GET", "/api/auth/login"},
		{"PUT", "/proxy/network/v2/api/site/default/traffic-flows"},
		{"DELETE", "/proxy/network/v2/api/site/default/traffic-flows"},
		{"GET", "/proxy/network/v2/api/site/default/traffic-flows"},
		{"POST", "/proxy/network/api/s/default/cmd/stamgr"},
		{"POST", "/proxy/network/v2/api/site/a/b/traffic-flows"},
		{"POST", "/proxy/network/v2/api/site//traffic-flows"},
		{"POST", "/v2/api/site/default/traffic-flows"},
		{"POST", "/proxy/network/v2/api/site/default/traffic-flows/extra"},
		{"POST", "/proxy/network/v2/api/site/default/traffic-flows?x=1"},
		{"POST", "/api/auth/login/"},
		{"POST", "/api/auth/other"},
	} {
		if err := do(r.method, r.path); err == nil {
			t.Errorf("%s %s was not refused", r.method, r.path)
		}
	}
	if got := s.Requests(); len(got) != 0 {
		t.Fatalf("gateway received %v, want nothing", got)
	}
	// The three allowed requests still work.
	if _, err := c.Flows(context.Background(), site, unifi.Query{}); err != nil {
		t.Fatalf("allowed requests must still work: %v", err)
	}
	if err := c.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := s.Requests(); len(got) != 3 {
		t.Fatalf("requests = %v, want login, flows, logout", got)
	}
}

func TestTransportAllowsEscapedSite(t *testing.T) {
	var paths []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.EscapedPath())
		w.Header().Set("X-Csrf-Token", "token")
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	t.Cleanup(srv.Close)
	c, err := unifi.New(unifi.Config{BaseURL: srv.URL, Username: testUser, Password: testPass, InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Flows(context.Background(), "My_site-2", unifi.Query{}); err != nil {
		t.Fatal(err)
	}
	if len(paths) != 2 || paths[1] != "/v2/api/site/My_site-2/traffic-flows" {
		t.Fatalf("paths = %v", paths)
	}
}

func TestNewRejectsBaseURLWithPath(t *testing.T) {
	_, err := unifi.New(unifi.Config{BaseURL: "https://192.0.2.1/unifi"})
	if err == nil || !strings.Contains(err.Error(), "--unifi-url") || !strings.Contains(err.Error(), "--unifi-path-prefix") {
		t.Fatalf("err = %v", err)
	}
	if _, err := unifi.New(unifi.Config{BaseURL: "https://192.0.2.1/"}); err != nil {
		t.Fatal(err)
	}
}

// Bypasses of the allow-list: odd site segments, an opaque URL, a Host override
// and another host. None may reach the gateway.
func TestTransportRefusesBypasses(t *testing.T) {
	s := fakegw.New(t)
	c := newClient(t, s, nil)
	rt := c.Transport()
	good := s.URL + "/proxy/network/v2/api/site/default/traffic-flows"
	mk := func(url string) *http.Request {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, url, strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		return req
	}
	reqs := map[string]*http.Request{}
	for name, seg := range map[string]string{"dot": ".", "dotdot": "..", "enc dotdot": "%2e%2e", "enc slash": "a%2Fb", "enc backslash": "a%5Cb", "space": "a%20b", "dot name": "a.b"} {
		reqs["site "+name] = mk(s.URL + "/proxy/network/v2/api/site/" + seg + "/traffic-flows")
	}
	op := mk(good)
	op.URL.Opaque = "//" + op.URL.Host + "/proxy/network/api/s/default/cmd/stamgr"
	reqs["opaque"] = op
	hostReq := mk(good)
	hostReq.Host = "other.example.net"
	reqs["host override"] = hostReq
	other := fakegw.New(t) // a reachable gateway on another host:port
	reqs["other host"] = mk(other.URL + "/proxy/network/v2/api/site/default/traffic-flows")
	defer func() {
		if got := other.Requests(); len(got) != 0 {
			t.Errorf("other host received %v", got)
		}
	}()
	for name, req := range reqs {
		resp, err := rt.RoundTrip(req)
		if err == nil {
			_ = resp.Body.Close()
			t.Errorf("%s was not refused", name)
		}
	}
	if got := s.Requests(); len(got) != 0 {
		t.Fatalf("gateway received %v", got)
	}
}

// ---- API key mode ----

const testKey = "test-key-not-real"

func keyClient(t *testing.T, baseURL string) *unifi.Client {
	t.Helper()
	c, err := unifi.New(unifi.Config{BaseURL: baseURL, PathPrefix: "/proxy/network", APIKey: testKey, InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAPIKeyFlowsWithoutLoginOrLogout(t *testing.T) {
	s := fakegw.New(t)
	s.SetAPIKey(testKey)
	s.Put(fakegw.NewFlow("id-1", base, 1))
	c := keyClient(t, s.URL)
	ctx := context.Background()
	for range 2 {
		page, err := c.Flows(ctx, site, unifi.Query{PageSize: 10})
		if err != nil {
			t.Fatal(err)
		}
		if len(page.Flows) != 1 {
			t.Fatalf("flows = %d, want 1", len(page.Flows))
		}
	}
	if err := c.Close(ctx); err != nil {
		t.Fatal(err)
	}
	want := []string{"POST /proxy/network/v2/api/site/default/traffic-flows", "POST /proxy/network/v2/api/site/default/traffic-flows"}
	if got := s.Requests(); !reflect.DeepEqual(got, want) {
		t.Fatalf("requests = %v, want only flow requests (no login, no logout)", got)
	}
	for _, h := range s.RequestHeaders() {
		if h.Get("X-Api-Key") != testKey {
			t.Errorf("X-API-KEY = %q", h.Get("X-Api-Key"))
		}
		if h.Get("Cookie") != "" || h.Get("X-Csrf-Token") != "" {
			t.Errorf("key mode sent a session cookie or CSRF token: %v", h)
		}
	}
}

func TestAPIKeyWrongKeyIsErrAuthWithoutKeyInError(t *testing.T) {
	s := fakegw.New(t)
	s.SetAPIKey("test-key-other")
	c := keyClient(t, s.URL)
	_, err := c.Flows(context.Background(), site, unifi.Query{PageSize: 10})
	if !errors.Is(err, unifi.ErrAuth) {
		t.Fatalf("err = %v, want ErrAuth", err)
	}
	for _, bad := range []string{testKey, "test-key-other"} {
		if strings.Contains(err.Error(), bad) {
			t.Errorf("error contains a key: %v", err)
		}
	}
	if !strings.Contains(err.Error(), "API key") {
		t.Errorf("error does not say the key was refused: %v", err)
	}
	if strings.Contains(err.Error(), "username") || strings.Contains(err.Error(), "password") {
		t.Errorf("error talks about a password in key mode: %v", err)
	}
	if got := s.Requests(); len(got) != 1 {
		t.Fatalf("requests = %v, want one (no re-login)", got)
	}
}

func TestAPIKey403IsErrAuth(t *testing.T) {
	gw := newRecorder(t, func(w http.ResponseWriter, r *http.Request) { http.Error(w, "forbidden", http.StatusForbidden) })
	_, err := keyClient(t, gw.srv.URL).Flows(context.Background(), site, unifi.Query{})
	if !errors.Is(err, unifi.ErrAuth) {
		t.Fatalf("err = %v, want ErrAuth", err)
	}
	if got := gw.requests(); len(got) != 1 {
		t.Fatalf("requests = %v, want one", got)
	}
}

func TestAPIKeyOtherFailuresAreAPIErrorsWithoutKey(t *testing.T) {
	gw := newRecorder(t, func(w http.ResponseWriter, r *http.Request) { http.Error(w, "boom", http.StatusInternalServerError) })
	_, err := keyClient(t, gw.srv.URL).Flows(context.Background(), site, unifi.Query{})
	assertAPIStatus(t, err, http.StatusInternalServerError)
	if strings.Contains(err.Error(), testKey) {
		t.Errorf("error contains the key: %v", err)
	}
}

func TestAPIKeyRedirectIsNotFollowedAndKeyNotForwarded(t *testing.T) {
	for _, code := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		target := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {})
		gw := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.srv.URL+"/proxy/network/v2/api/site/default/traffic-flows", code)
		})
		_, err := keyClient(t, gw.srv.URL).Flows(context.Background(), site, unifi.Query{})
		assertAPIStatus(t, err, code)
		if got := target.requests(); len(got) != 0 {
			t.Fatalf("%d: redirect target received %v", code, got)
		}
		if strings.Contains(err.Error(), testKey) {
			t.Errorf("error contains the key: %v", err)
		}
	}
}

func TestAPIKeyHeaderOnlyOnFlowsPost(t *testing.T) {
	var got http.Header
	gw := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		_, _ = w.Write([]byte(`{"data":[]}`))
	})
	if _, err := keyClient(t, gw.srv.URL).Flows(context.Background(), site, unifi.Query{}); err != nil {
		t.Fatal(err)
	}
	if got.Get("X-Api-Key") != testKey {
		t.Fatalf("X-API-KEY = %q", got.Get("X-Api-Key"))
	}
	if got.Get("Authorization") != "" || got.Get("Cookie") != "" {
		t.Errorf("unexpected credentials headers: %v", got)
	}
}

func TestAPIKeyTransportAllowsOnlyFlows(t *testing.T) {
	s := fakegw.New(t)
	s.SetAPIKey(testKey)
	c := keyClient(t, s.URL)
	rt := c.Transport()
	do := func(method, url string) error {
		req, err := http.NewRequestWithContext(context.Background(), method, url, strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-API-KEY", testKey)
		resp, err := rt.RoundTrip(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}
	other := fakegw.New(t)
	for _, r := range []struct{ method, url string }{
		{"POST", s.URL + "/api/auth/login"},
		{"POST", s.URL + "/api/auth/logout"},
		{"GET", s.URL + "/proxy/network/v2/api/site/default/traffic-flows"},
		{"POST", s.URL + "/proxy/network/api/s/default/cmd/stamgr"},
		{"POST", s.URL + "/proxy/network/v2/api/site/default/traffic-flows?x=1"},
		{"POST", other.URL + "/proxy/network/v2/api/site/default/traffic-flows"},
	} {
		if err := do(r.method, r.url); err == nil {
			t.Errorf("%s %s was not refused in key mode", r.method, r.url)
		}
	}
	if got := s.Requests(); len(got) != 0 {
		t.Fatalf("gateway received %v, want nothing", got)
	}
	if got := other.Requests(); len(got) != 0 {
		t.Fatalf("other host received %v, want nothing", got)
	}
	if err := do("POST", s.URL+"/proxy/network/v2/api/site/default/traffic-flows"); err != nil {
		t.Fatalf("the flows request must still work: %v", err)
	}
}

func TestAPIKeyAndPasswordTogetherRejected(t *testing.T) {
	_, err := unifi.New(unifi.Config{BaseURL: "https://192.0.2.1", APIKey: testKey, Username: testUser, Password: testPass})
	if err == nil {
		t.Fatal("want an error")
	}
	if strings.Contains(err.Error(), testKey) || strings.Contains(err.Error(), testPass) {
		t.Errorf("error repeats a secret: %v", err)
	}
}

// A gateway that answers a key request with a cookie and a CSRF token must not
// turn key mode into session mode: later requests carry neither.
func TestAPIKeyModeIgnoresCookiesAndCSRFTokens(t *testing.T) {
	var mu sync.Mutex
	var seen []http.Header
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Clone())
		mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: "example-session", Path: "/"})
		w.Header().Set("X-Updated-Csrf-Token", "example-csrf")
		w.Header().Set("X-Csrf-Token", "example-csrf")
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	t.Cleanup(srv.Close)
	c := keyClient(t, srv.URL)
	for range 3 {
		if _, err := c.Flows(context.Background(), site, unifi.Query{}); err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 3 {
		t.Fatalf("requests = %d", len(seen))
	}
	for i, h := range seen {
		if h.Get("Cookie") != "" || h.Get("X-Csrf-Token") != "" {
			t.Errorf("request %d carried a cookie or CSRF token: %v", i+1, h)
		}
		if h.Get("X-Api-Key") != testKey {
			t.Errorf("request %d lost the key", i+1)
		}
	}
}

func TestAPIKey429IsErrAuth(t *testing.T) {
	gw := newRecorder(t, func(w http.ResponseWriter, r *http.Request) { http.Error(w, "slow down", http.StatusTooManyRequests) })
	_, err := keyClient(t, gw.srv.URL).Flows(context.Background(), site, unifi.Query{})
	if !errors.Is(err, unifi.ErrAuth) {
		t.Fatalf("err = %v, want ErrAuth", err)
	}
	if strings.Contains(err.Error(), testKey) {
		t.Errorf("error contains the key: %v", err)
	}
}
