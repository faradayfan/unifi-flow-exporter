package sink

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/faradayfan/unifi-flow-exporter/internal/flow"
)

type recorded struct {
	path   string
	header http.Header
	body   []byte
}

type lokiServer struct {
	*httptest.Server
	mu   sync.Mutex
	reqs []recorded
}

func newLokiServer(t *testing.T, status int, respBody string) *lokiServer {
	t.Helper()
	ls := &lokiServer{}
	ls.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		ls.mu.Lock()
		ls.reqs = append(ls.reqs, recorded{r.URL.Path, r.Header.Clone(), b})
		ls.mu.Unlock()
		w.WriteHeader(status)
		_, _ = io.WriteString(w, respBody)
	}))
	t.Cleanup(ls.Close)
	return ls
}

type pushBody struct {
	Streams []struct {
		Stream map[string]string `json:"stream"`
		Values [][]string        `json:"values"`
	} `json:"streams"`
}

func decodePush(t *testing.T, b []byte) pushBody {
	t.Helper()
	var p pushBody
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatalf("push body is not JSON: %v: %s", err, b)
	}
	return p
}

var t0 = time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)

func mkLine(id, action string, at time.Time) flow.Line {
	ev := testEvent(id, action, at)
	return flow.Map(ev, flow.Options{ClientIdentity: flow.IdentityKeep, Destinations: flow.DestinationsKeep})
}

func TestLokiPushShape(t *testing.T) {
	srv := newLokiServer(t, 204, "")
	s, err := NewLoki(LokiConfig{URL: srv.URL, Site: "default"})
	if err != nil {
		t.Fatal(err)
	}
	lines := []flow.Line{
		mkLine("c", "blocked", t0.Add(3*time.Second)),
		mkLine("a", "blocked", t0.Add(1*time.Second)),
		mkLine("b", "allowed", t0.Add(2*time.Second)),
	}
	if err := s.Write(context.Background(), lines); err != nil {
		t.Fatal(err)
	}
	if len(srv.reqs) != 1 || srv.reqs[0].path != "/loki/api/v1/push" {
		t.Fatalf("requests = %+v", srv.reqs)
	}
	if ct := srv.reqs[0].header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("content type %q", ct)
	}
	p := decodePush(t, srv.reqs[0].body)
	if len(p.Streams) != 2 {
		t.Fatalf("streams = %d, want 2", len(p.Streams))
	}
	total := 0
	for _, st := range p.Streams {
		prev := ""
		for _, v := range st.Values {
			total++
			if len(v) != 2 {
				t.Fatalf("value %v", v)
			}
			if len(v[0]) != 19 || strings.Trim(v[0], "0123456789") != "" {
				t.Errorf("timestamp %q is not ns epoch digits", v[0])
			}
			if v[0] <= prev {
				t.Errorf("values not ascending: %q after %q", v[0], prev)
			}
			prev = v[0]
			if !json.Valid([]byte(v[1])) {
				t.Errorf("line not JSON: %s", v[1])
			}
		}
	}
	if total != 3 {
		t.Errorf("values = %d", total)
	}
	for _, st := range p.Streams {
		if st.Stream["action"] == "blocked" {
			if st.Values[0][0] != "1797674401000000000" {
				t.Errorf("first ts %q", st.Values[0][0])
			}
		}
	}
}

func TestLokiLabels(t *testing.T) {
	srv := newLokiServer(t, 204, "")
	s, _ := NewLoki(LokiConfig{URL: srv.URL, Site: "default", StaticLabels: map[string]string{"env": "home"}})
	if err := s.Write(context.Background(), []flow.Line{mkLine("a", "blocked", t0)}); err != nil {
		t.Fatal(err)
	}
	got := decodePush(t, srv.reqs[0].body).Streams[0].Stream
	want := map[string]string{
		"job": "unifi-flows", "site": "default", "action": "blocked", "direction": "outgoing",
		"risk": "low", "policy_type": "CLIENT_CONTENT_FILTERING", "env": "home",
	}
	if len(got) != len(want) {
		t.Errorf("labels = %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("label %s = %q, want %q", k, got[k], v)
		}
	}
}

func TestLokiAuthHeaders(t *testing.T) {
	srv := newLokiServer(t, 204, "")
	s, _ := NewLoki(LokiConfig{URL: srv.URL, BasicUser: "u", BasicPassword: "p", TenantID: "tenant1",
		Headers: map[string]string{"X-Extra": "yes"}})
	_ = s.Write(context.Background(), []flow.Line{mkLine("a", "blocked", t0)})
	h := srv.reqs[0].header
	if h.Get("X-Scope-OrgID") != "tenant1" || h.Get("X-Extra") != "yes" {
		t.Errorf("headers %v", h)
	}
	if u, p, ok := (&http.Request{Header: h}).BasicAuth(); !ok || u != "u" || p != "p" {
		t.Errorf("basic auth %v %v %v", u, p, ok)
	}

	srv2 := newLokiServer(t, 204, "")
	s2, _ := NewLoki(LokiConfig{URL: srv2.URL, BearerToken: "tok"})
	_ = s2.Write(context.Background(), []flow.Line{mkLine("a", "blocked", t0)})
	if got := srv2.reqs[0].header.Get("Authorization"); got != "Bearer tok" {
		t.Errorf("authorization %q", got)
	}
}

func TestLokiBatches(t *testing.T) {
	srv := newLokiServer(t, 204, "")
	s, _ := NewLoki(LokiConfig{URL: srv.URL, BatchSize: 500})
	var lines []flow.Line
	for i := range 1200 {
		lines = append(lines, mkLine("id", "blocked", t0.Add(time.Duration(i)*time.Millisecond)))
	}
	if err := s.Write(context.Background(), lines); err != nil {
		t.Fatal(err)
	}
	if len(srv.reqs) != 3 {
		t.Fatalf("requests = %d, want 3", len(srv.reqs))
	}
}

func TestLokiNon2xxIsError(t *testing.T) {
	srv := newLokiServer(t, 500, strings.Repeat("x", 1000))
	s, _ := NewLoki(LokiConfig{URL: srv.URL})
	err := s.Write(context.Background(), []flow.Line{mkLine("a", "blocked", t0)})
	if err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("err = %v", err)
	}
	if strings.Count(err.Error(), "x") != 256 {
		t.Errorf("body not cut to 256 bytes: %d", strings.Count(err.Error(), "x"))
	}
}

func TestLokiURLWithOrWithoutPath(t *testing.T) {
	for _, suffix := range []string{"", "/", "/loki/api/v1/push"} {
		srv := newLokiServer(t, 204, "")
		s, err := NewLoki(LokiConfig{URL: srv.URL + suffix})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Write(context.Background(), []flow.Line{mkLine("a", "blocked", t0)}); err != nil {
			t.Fatal(err)
		}
		if srv.reqs[0].path != "/loki/api/v1/push" {
			t.Errorf("suffix %q: path %q", suffix, srv.reqs[0].path)
		}
	}
	if _, err := NewLoki(LokiConfig{URL: ""}); err == nil {
		t.Error("empty URL accepted")
	}
}

// A query on the URL, such as VictoriaLogs' _msg_field, is sent with every
// push, with or without the push path (#26).
func TestLokiURLKeepsQuery(t *testing.T) {
	for _, suffix := range []string{"?_msg_field=message", "/loki/api/v1/push?_msg_field=message"} {
		var got string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got = r.URL.Path + "?" + r.URL.RawQuery
			w.WriteHeader(http.StatusNoContent)
		}))
		s, err := NewLoki(LokiConfig{URL: srv.URL + suffix})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Write(context.Background(), []flow.Line{mkLine("a", "blocked", t0)}); err != nil {
			t.Fatal(err)
		}
		srv.Close()
		if got != "/loki/api/v1/push?_msg_field=message" {
			t.Errorf("URL %q: request %q", suffix, got)
		}
	}
}

func TestLokiNeverLogsSecrets(t *testing.T) {
	const pw, tok, hv, tn = "s3cret-password", "s3cret-token", "s3cret-header", "tenant-secret-9"
	// A server that echoes the credentials back in its body.
	srv := newLokiServer(t, 401, "bad credentials "+pw+" "+tok+" "+hv+" no such tenant "+tn)
	s, _ := NewLoki(LokiConfig{URL: srv.URL, BasicUser: "u", BasicPassword: pw, BearerToken: tok, TenantID: tn,
		Headers: map[string]string{"X-Key": hv}})
	err := s.Write(context.Background(), []flow.Line{mkLine("a", "blocked", t0)})
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("err = %v", err)
	}
	for _, secret := range []string{pw, tok, hv, tn} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("error contains secret %q: %v", secret, err)
		}
	}
	// Transport errors must not leak credentials embedded in the URL.
	s2, _ := NewLoki(LokiConfig{URL: "http://user:" + pw + "@127.0.0.1:1", Timeout: time.Second})
	err = s2.Write(context.Background(), []flow.Line{mkLine("a", "blocked", t0)})
	if err == nil || strings.Contains(err.Error(), pw) {
		t.Errorf("transport error leaks or is nil: %v", err)
	}
}

func TestLokiDoesNotFollowRedirects(t *testing.T) {
	other := newLokiServer(t, 204, "")
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/loki/api/v1/push", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redir.Close)
	s, _ := NewLoki(LokiConfig{URL: redir.URL, TenantID: "t1", BearerToken: "tok-redirect",
		Headers: map[string]string{"X-Key": "hv-redirect"}})
	err := s.Write(context.Background(), []flow.Line{mkLine("a", "blocked", t0)})
	if err == nil || !strings.Contains(err.Error(), "307") {
		t.Fatalf("err = %v, want one mentioning 307", err)
	}
	for _, secret := range []string{"tok-redirect", "hv-redirect", "t1"} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("error contains %q", secret)
		}
	}
	if len(other.reqs) != 0 {
		t.Errorf("redirect target received %d requests", len(other.reqs))
	}
}

func TestLokiOrderAcrossBatches(t *testing.T) {
	srv := newLokiServer(t, 204, "")
	s, _ := NewLoki(LokiConfig{URL: srv.URL, BatchSize: 2})
	var lines []flow.Line
	for _, sec := range []int{5, 6, 1, 2} {
		lines = append(lines, mkLine("a", "blocked", t0.Add(time.Duration(sec)*time.Second)))
	}
	if err := s.Write(context.Background(), lines); err != nil {
		t.Fatal(err)
	}
	if len(srv.reqs) != 2 {
		t.Fatalf("requests = %d", len(srv.reqs))
	}
	last := ""
	for i, r := range srv.reqs {
		for _, st := range decodePush(t, r.body).Streams {
			for _, v := range st.Values {
				if v[0] < last {
					t.Errorf("request %d value %s earlier than previous %s", i, v[0], last)
				}
				last = v[0]
			}
		}
	}
}
