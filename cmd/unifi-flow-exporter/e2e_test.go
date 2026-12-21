package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/faradayfan/unifi-flow-exporter/internal/fakegw"
)

const (
	gwUser   = "example-user"
	gwPass   = "example-pass-e2e-3141"
	lokiTok  = "example-bearer-e2e-1618"
	waitMax  = 20 * time.Second
	interval = "100ms"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(waitMax)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// fakeLoki records every line it accepts. status decides the answer to the
// n-th push (1-based).
type fakeLoki struct {
	*httptest.Server
	mu      sync.Mutex
	pushes  int
	lines   []pushedLine
	streams []map[string]string
	auth    []string
	status  func(n int) int
	errBody string
	before  func() // called at the start of every push, outside the lock; set before start
}

type pushedLine struct {
	FlowID     string `json:"flow_id"`
	Count      int    `json:"count"`
	CountDelta int    `json:"count_delta"`
	Update     bool   `json:"update"`
}

func newFakeLoki(t *testing.T, status func(n int) int) *fakeLoki {
	l := &fakeLoki{status: status}
	l.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if l.before != nil {
			l.before()
		}
		body, _ := io.ReadAll(r.Body)
		l.mu.Lock()
		defer l.mu.Unlock()
		l.pushes++
		if code := l.status(l.pushes); code != http.StatusNoContent {
			w.WriteHeader(code)
			_, _ = io.WriteString(w, l.errBody)
			return
		}
		l.auth = append(l.auth, r.Header.Get("Authorization"))
		var p struct {
			Streams []struct {
				Stream map[string]string `json:"stream"`
				Values [][2]string       `json:"values"`
			} `json:"streams"`
		}
		if err := json.Unmarshal(body, &p); err != nil {
			t.Errorf("push body: %v", err)
		}
		for _, s := range p.Streams {
			l.streams = append(l.streams, s.Stream)
			for _, v := range s.Values {
				var pl pushedLine
				if err := json.Unmarshal([]byte(v[1]), &pl); err != nil {
					t.Errorf("line: %v", err)
				}
				l.lines = append(l.lines, pl)
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(l.Close)
	return l
}

func (l *fakeLoki) snapshot() []pushedLine {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]pushedLine(nil), l.lines...)
}

func (l *fakeLoki) count() int { return len(l.snapshot()) }

func always204(int) int { return http.StatusNoContent }

type exporter struct {
	t      *testing.T
	cancel context.CancelFunc
	done   chan int
	stderr *syncBuf
	stdout *syncBuf
	base   string
}

// start runs the real run() against gw and loki. extra args follow the common ones.
func start(t *testing.T, gw *fakegw.Server, loki *fakeLoki, extra ...string) *exporter {
	t.Helper()
	gw.SetCredentials(gwUser, gwPass)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, gw.CACertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{
		"--unifi-url=" + gw.URL, "--unifi-ca-file=" + ca, "--listen=127.0.0.1:0",
		"--poll-interval=" + interval, "--output=loki", "--loki-url=" + loki.URL,
	}
	args = append(args, extra...)
	envs := map[string]string{
		"UFE_UNIFI_USERNAME": gwUser, "UFE_UNIFI_PASSWORD": gwPass, "UFE_LOKI_BEARER_TOKEN": lokiTok,
	}
	return startArgs(t, args, envs)
}

func startArgs(t *testing.T, args []string, envs map[string]string) *exporter {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	e := &exporter{t: t, cancel: cancel, done: make(chan int, 1), stderr: &syncBuf{}, stdout: &syncBuf{}}
	go func() {
		e.done <- run(ctx, args, func(k string) string { return envs[k] }, e.stdout, e.stderr)
	}()
	t.Cleanup(func() { cancel() })
	waitFor(t, "the HTTP listener", func() bool {
		for _, ln := range strings.Split(e.stderr.String(), "\n") {
			var rec struct {
				Msg  string `json:"msg"`
				Addr string `json:"addr"`
			}
			if json.Unmarshal([]byte(ln), &rec) == nil && rec.Msg == "listening" {
				e.base = "http://" + rec.Addr
				return true
			}
		}
		select {
		case code := <-e.done:
			t.Fatalf("run exited early with %d: %s", code, e.stderr.String())
		default:
		}
		return false
	})
	return e
}

// stop cancels the run and returns its exit code.
func (e *exporter) stop() int {
	e.t.Helper()
	e.cancel()
	select {
	case code := <-e.done:
		return code
	case <-time.After(waitMax):
		e.t.Fatal("run did not return after cancel")
		return -1
	}
}

func (e *exporter) get(path string) (int, string) {
	e.t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, e.base+path, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// sum adds up every sample of a metric (any labels).
func (e *exporter) sum(name string) float64 {
	e.t.Helper()
	_, body := e.get("/metrics")
	var total float64
	for _, ln := range strings.Split(body, "\n") {
		if strings.HasPrefix(ln, name+"{") || strings.HasPrefix(ln, name+" ") {
			v, err := strconv.ParseFloat(ln[strings.LastIndex(ln, " ")+1:], 64)
			if err != nil {
				e.t.Fatalf("bad sample %q", ln)
			}
			total += v
		}
	}
	return total
}

func newFlows(gw *fakegw.Server, counts ...int) {
	for i, c := range counts {
		id := fmt.Sprintf("e2e-%d", i+1)
		gw.Put(fakegw.NewFlow(id, time.Now().Add(-time.Duration(30+i)*time.Second), c))
	}
}

func TestEndToEnd(t *testing.T) {
	gw := fakegw.New(t)
	loki := newFakeLoki(t, always204)
	newFlows(gw, 1, 2, 1, 3, 1)
	e := start(t, gw, loki, "--poll-interval=250ms")

	waitFor(t, "5 lines", func() bool { return loki.count() == 5 })
	grown := fakegw.NewFlow("e2e-1", time.Now().Add(-30*time.Second), 4)
	gw.Put(grown)
	waitFor(t, "6 lines", func() bool { return loki.count() == 6 })

	lines := loki.snapshot()
	deltas := 0
	for _, l := range lines {
		deltas += l.CountDelta
	}
	if want := 4 + 2 + 1 + 3 + 1; deltas != want {
		t.Errorf("sum(count_delta) = %d, want the total count %d", deltas, want)
	}
	if lines[5].FlowID != "e2e-1" || !lines[5].Update || lines[5].CountDelta != 3 {
		t.Errorf("last line = %+v, want the growth of e2e-1 by 3", lines[5])
	}
	if got := e.sum("unifi_flow_connections_total"); got != 11 {
		t.Errorf("connections_total = %v, want 11", got)
	}
	if got := e.sum("unifi_flow_records_total"); got != 5 {
		t.Errorf("records_total = %v, want 5", got)
	}
	if got := e.sum("unifi_flow_exporter_lines_total"); got != 6 {
		t.Errorf("lines_total = %v, want 6", got)
	}
	if code, _ := e.get("/readyz"); code != http.StatusOK {
		t.Errorf("/readyz = %d", code)
	}
	if code, _ := e.get("/healthz"); code != http.StatusOK {
		t.Errorf("/healthz = %d", code)
	}
	if code := e.stop(); code != 0 {
		t.Errorf("exit code %d", code)
	}
	for _, a := range loki.auth {
		if a != "Bearer "+lokiTok {
			t.Errorf("Authorization = %q", a)
			break
		}
	}
}

func TestEndToEndLokiDownThenUp(t *testing.T) {
	gw := fakegw.New(t)
	loki := newFakeLoki(t, func(n int) int {
		if n <= 3 {
			return http.StatusInternalServerError
		}
		return http.StatusNoContent
	})
	newFlows(gw, 1, 1, 1, 1, 1)
	e := start(t, gw, loki)
	waitFor(t, "5 lines", func() bool { return loki.count() >= 5 })
	time.Sleep(3 * 100 * time.Millisecond) // more polls: nothing may repeat
	seen := map[string]int{}
	for _, l := range loki.snapshot() {
		seen[l.FlowID]++
	}
	if len(seen) != 5 {
		t.Errorf("flows delivered = %v", seen)
	}
	for id, n := range seen {
		if n != 1 {
			t.Errorf("flow %s delivered %d times", id, n)
		}
	}
	_, body := e.get("/metrics")
	if !strings.Contains(body, `unifi_flow_exporter_poll_errors_total{kind="output"} 3`) {
		t.Errorf("want 3 output poll errors in:\n%s", body)
	}
	_ = e.stop()
}

func TestEndToEndRestartWithState(t *testing.T) {
	gw := fakegw.New(t)
	loki := newFakeLoki(t, always204)
	newFlows(gw, 1, 2, 3, 1, 1)
	state := filepath.Join(t.TempDir(), "state.json")

	first := start(t, gw, loki, "--state-file="+state)
	// Wait for the poll to finish, not just for the lines to arrive: the state
	// is saved after the output accepts the batch, and stopping in between is
	// allowed to resend that batch (at-least-once).
	waitFor(t, "5 lines and a finished poll", func() bool {
		return loki.count() == 5 && first.sum("unifi_flow_exporter_last_success_timestamp_seconds") > 0
	})
	if code := first.stop(); code != 0 {
		t.Fatalf("first run exit code %d", code)
	}

	second := start(t, gw, loki, "--state-file="+state)
	waitFor(t, "3 polls of the second run", func() bool {
		return second.sum("unifi_flow_exporter_poll_duration_seconds_count") >= 3
	})
	if n := loki.count(); n != 5 {
		t.Errorf("lines after restart = %d, want 5 (nothing repeated)", n)
	}
	if got := second.sum("unifi_flow_exporter_lines_total"); got != 0 {
		t.Errorf("second run wrote %v lines", got)
	}
	_ = second.stop()
}

func TestEndToEndSessionExpiry(t *testing.T) {
	gw := fakegw.New(t)
	loki := newFakeLoki(t, always204)
	newFlows(gw, 1, 1, 1)
	e := start(t, gw, loki)
	waitFor(t, "3 lines", func() bool { return loki.count() == 3 })
	gw.ExpireSessions()
	gw.Put(fakegw.NewFlow("e2e-late", time.Now().Add(-20*time.Second), 1))
	waitFor(t, "the flow after the expiry", func() bool { return loki.count() == 4 })
	if got := e.sum("unifi_flow_exporter_poll_errors_total"); got != 0 {
		t.Errorf("poll errors = %v", got)
	}
	logins := 0
	for _, r := range gw.Requests() {
		if r == "POST /api/auth/login" {
			logins++
		}
	}
	if logins != 2 {
		t.Errorf("logins = %d, want 2", logins)
	}
	_ = e.stop()
}

func TestGracefulShutdownLogsOut(t *testing.T) {
	gw := fakegw.New(t)
	loki := newFakeLoki(t, always204)
	newFlows(gw, 1)
	e := start(t, gw, loki)
	waitFor(t, "a line", func() bool { return loki.count() == 1 })
	if code := e.stop(); code != 0 {
		t.Errorf("exit code %d", code)
	}
	reqs := gw.Requests()
	if len(reqs) == 0 || reqs[len(reqs)-1] != "POST /api/auth/logout" {
		t.Errorf("requests end with %v, want a logout", reqs)
	}
}

// countReq counts the requests equal to want.
func countReq(reqs []string, want string) int {
	n := 0
	for _, r := range reqs {
		if r == want {
			n++
		}
	}
	return n
}

// holdFirstPush makes loki's first push wait until release is closed, and
// closes the returned channel when that push arrives.
func holdFirstPush(t *testing.T, loki *fakeLoki) (entered, release chan struct{}) {
	t.Helper()
	entered, release = make(chan struct{}), make(chan struct{})
	var once sync.Once
	loki.before = func() { once.Do(func() { close(entered); <-release }) }
	return entered, release
}

func waitChan(t *testing.T, what string, c chan struct{}) {
	t.Helper()
	select {
	case <-c:
	case <-time.After(waitMax):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// A shutdown while a batch is being written lets the write finish, saves the
// state, and still logs out; a restart sends nothing twice (#6).
func TestShutdownDuringAWriteFinishesItAndLogsOut(t *testing.T) {
	gw := fakegw.New(t)
	loki := newFakeLoki(t, always204)
	entered, release := holdFirstPush(t, loki)
	state := filepath.Join(t.TempDir(), "state.json")
	newFlows(gw, 1)
	e := start(t, gw, loki, "--state-file="+state)
	waitChan(t, "the first push", entered)
	e.cancel() // the shutdown signal arrives during the write
	close(release)
	if code := e.stop(); code != 0 {
		t.Fatalf("exit code %d: %s", code, e.stderr.String())
	}
	if n := loki.count(); n != 1 {
		t.Fatalf("lines delivered = %d, want 1", n)
	}
	if strings.Contains(e.stderr.String(), "poll failed") {
		t.Errorf("a poll that finished during shutdown was logged as failed: %s", e.stderr.String())
	}
	reqs := gw.Requests()
	if len(reqs) == 0 || reqs[len(reqs)-1] != "POST /api/auth/logout" {
		t.Errorf("requests end with %v, want a logout", reqs)
	}

	loki2 := newFakeLoki(t, always204)
	e2 := start(t, gw, loki2, "--state-file="+state)
	polls := countReq(gw.Requests(), flowRequest)
	waitFor(t, "two more polls", func() bool { return countReq(gw.Requests(), flowRequest) >= polls+2 })
	_ = e2.stop()
	if n := loki2.count(); n != 0 {
		t.Fatalf("after the restart %d lines were sent again, want 0", n)
	}
}

// A poll that outlives the grace period is cancelled, logged at info level and
// not counted as a poll error (#6).
func TestShutdownCancelledPollIsLoggedNotCounted(t *testing.T) {
	old := shutdownGrace
	shutdownGrace = 50 * time.Millisecond
	t.Cleanup(func() { shutdownGrace = old })
	gw := fakegw.New(t)
	loki := newFakeLoki(t, always204)
	entered, release := holdFirstPush(t, loki)
	t.Cleanup(func() { close(release) })
	newFlows(gw, 1)
	e := start(t, gw, loki)
	waitChan(t, "the first push", entered)
	if code := e.stop(); code != 0 {
		t.Fatalf("exit code %d: %s", code, e.stderr.String())
	}
	logs := e.stderr.String()
	if strings.Contains(logs, "poll failed") {
		t.Errorf("the cancelled poll was logged as failed: %s", logs)
	}
	found := false
	for _, ln := range strings.Split(logs, "\n") {
		var rec struct{ Level, Msg string }
		if json.Unmarshal([]byte(ln), &rec) == nil && strings.Contains(rec.Msg, "cancelled") {
			found = true
			if rec.Level != "INFO" {
				t.Errorf("cancelled poll logged at %s, want INFO: %s", rec.Level, ln)
			}
		}
	}
	if !found {
		t.Errorf("no log line about the cancelled poll: %s", logs)
	}
}

func TestOnlyAllowedRequestsEndToEnd(t *testing.T) {
	gw := fakegw.New(t)
	loki := newFakeLoki(t, always204)
	newFlows(gw, 1, 1)
	e := start(t, gw, loki)
	waitFor(t, "2 lines", func() bool { return loki.count() == 2 })
	gw.ExpireSessions()
	gw.FailNext(1, 500)
	waitFor(t, "an error and a recovery", func() bool { return e.sum("unifi_flow_exporter_poll_errors_total") >= 1 })
	_ = e.stop()
	allowed := map[string]bool{
		"POST /api/auth/login":                                  true,
		"POST /api/auth/logout":                                 true,
		"POST /proxy/network/v2/api/site/default/traffic-flows": true,
	}
	reqs := gw.Requests()
	if len(reqs) < 3 {
		t.Fatalf("requests = %v", reqs)
	}
	for _, r := range reqs {
		if !allowed[r] {
			t.Errorf("unexpected request %q", r)
		}
	}
}

func TestNoSecretInLogs(t *testing.T) {
	gw := fakegw.New(t)
	loki := newFakeLoki(t, func(n int) int {
		if n == 1 {
			return http.StatusInternalServerError
		}
		return http.StatusNoContent
	})
	loki.errBody = "rejected line from 198.51.100.7 for host.example.com"
	newFlows(gw, 1, 1)
	const hashKey = "example-hash-key-e2e-2718"
	gw.SetCredentials(gwUser, gwPass)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, gw.CACertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	e := startArgs(t, []string{
		"--unifi-url=" + gw.URL, "--unifi-ca-file=" + ca, "--listen=127.0.0.1:0", "--poll-interval=" + interval,
		"--output=stdout,loki", "--loki-url=" + loki.URL, "--log-level=debug", "--client-identity=hash",
	}, map[string]string{
		"UFE_UNIFI_USERNAME": gwUser, "UFE_UNIFI_PASSWORD": gwPass, "UFE_LOKI_BEARER_TOKEN": lokiTok, "UFE_HASH_KEY": hashKey,
	})
	waitFor(t, "2 lines", func() bool { return loki.count() == 2 })
	waitFor(t, "an output error", func() bool { return e.sum("unifi_flow_exporter_poll_errors_total") >= 1 })
	_ = e.stop()
	logs := e.stderr.String()
	for _, bad := range []string{gwPass, lokiTok, hashKey, gwUser, "198.51.100.7", "10.0.0.20", "host.example.com", "e2e-1", "e2e-2", "02:00:00"} {
		if strings.Contains(logs, bad) {
			t.Errorf("stderr contains %q:\n%s", bad, logs)
		}
	}
	if !strings.Contains(logs, "poll failed") {
		t.Errorf("the failed poll was not logged:\n%s", logs)
	}
	// the flows themselves went to stdout
	if !strings.Contains(e.stdout.String(), `"flow_id"`) {
		t.Error("stdout has no flow lines")
	}
}

func TestInsecureSkipVerifyWarnsOnce(t *testing.T) {
	gw := fakegw.New(t)
	loki := newFakeLoki(t, always204)
	newFlows(gw, 1)
	gw.SetCredentials(gwUser, gwPass)
	e := startArgs(t, []string{
		"--unifi-url=" + gw.URL, "--unifi-insecure-skip-verify", "--listen=127.0.0.1:0", "--poll-interval=" + interval,
		"--output=loki", "--loki-url=" + loki.URL,
	}, map[string]string{"UFE_UNIFI_USERNAME": gwUser, "UFE_UNIFI_PASSWORD": gwPass})
	waitFor(t, "a line", func() bool { return loki.count() == 1 })
	time.Sleep(300 * time.Millisecond)
	_ = e.stop()
	if n := strings.Count(e.stderr.String(), "certificate verification is off"); n != 1 {
		t.Errorf("warned %d times:\n%s", n, e.stderr.String())
	}
}

func TestConfigurationErrorExitsNonZero(t *testing.T) {
	var out, errb syncBuf
	code := run(context.Background(), []string{"--poll-interval=0s"}, func(k string) string {
		return map[string]string{"UFE_UNIFI_URL": "https://192.0.2.1", "UFE_UNIFI_USERNAME": "u", "UFE_UNIFI_PASSWORD": gwPass}[k]
	}, &out, &errb)
	if code == 0 {
		t.Fatal("exit code 0")
	}
	if !strings.Contains(errb.String(), "--poll-interval") || strings.Contains(errb.String(), gwPass) {
		t.Errorf("stderr = %q", errb.String())
	}
	if out.String() != "" {
		t.Errorf("stdout = %q", out.String())
	}
}

func TestPrintConfigVersionHelp(t *testing.T) {
	envs := map[string]string{"UFE_UNIFI_URL": "https://192.0.2.1", "UFE_UNIFI_USERNAME": "example-user", "UFE_UNIFI_PASSWORD": gwPass}
	getenv := func(k string) string { return envs[k] }

	var out, errb syncBuf
	if code := run(context.Background(), []string{"--print-config"}, getenv, &out, &errb); code != 0 {
		t.Fatalf("--print-config exit %d: %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "site = default") || strings.Contains(out.String(), gwPass) || !strings.Contains(out.String(), "unifi-password = ***") {
		t.Errorf("--print-config:\n%s", out.String())
	}

	out, errb = syncBuf{}, syncBuf{}
	if code := run(context.Background(), []string{"--version"}, getenv, &out, &errb); code != 0 || !strings.HasPrefix(out.String(), "unifi-flow-exporter ") {
		t.Errorf("--version: %d %q", code, out.String())
	}

	out, errb = syncBuf{}, syncBuf{}
	if code := run(context.Background(), []string{"--help"}, func(string) string { return "" }, &out, &errb); code != 0 || !strings.Contains(out.String(), "--unifi-url") {
		t.Errorf("--help: %d %q", code, out.String())
	}
}

func (l *fakeLoki) streamLabels() []map[string]string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]map[string]string(nil), l.streams...)
}

// startStdout runs the exporter with the stdout output only.
func startStdout(t *testing.T, gw *fakegw.Server, envs map[string]string, extra ...string) *exporter {
	t.Helper()
	gw.SetCredentials(gwUser, gwPass)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, gw.CACertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	args := append([]string{
		"--unifi-url=" + gw.URL, "--unifi-ca-file=" + ca, "--listen=127.0.0.1:0",
		"--poll-interval=" + interval, "--output=stdout",
	}, extra...)
	all := map[string]string{"UFE_UNIFI_USERNAME": gwUser, "UFE_UNIFI_PASSWORD": gwPass}
	for k, v := range envs {
		all[k] = v
	}
	return startArgs(t, args, all)
}

// stdoutLines returns the flow lines written so far, decoded generically.
func (e *exporter) stdoutLines() []map[string]any {
	var out []map[string]any
	for _, ln := range strings.Split(e.stdout.String(), "\n") {
		if ln == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(ln), &m); err != nil {
			e.t.Fatalf("stdout line is not JSON: %q", ln)
		}
		out = append(out, m)
	}
	return out
}

func (e *exporter) waitPolls(n float64) {
	e.t.Helper()
	waitFor(e.t, "polls", func() bool { return e.sum("unifi_flow_exporter_poll_duration_seconds_count") >= n })
}

func TestEndToEndAuthBackoff(t *testing.T) {
	gw := fakegw.New(t)
	newFlows(gw, 1, 1)
	gw.SetCredentials(gwUser, "example-other-pass-0000") // the exporter's password is wrong
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, gw.CACertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	loki := newFakeLoki(t, always204)
	e := startArgs(t, []string{
		"--unifi-url=" + gw.URL, "--unifi-ca-file=" + ca, "--listen=127.0.0.1:0", "--poll-interval=50ms",
		"--output=loki", "--loki-url=" + loki.URL,
	}, map[string]string{"UFE_UNIFI_USERNAME": gwUser, "UFE_UNIFI_PASSWORD": gwPass})

	time.Sleep(1500 * time.Millisecond) // about 30 poll intervals
	logins := func() int {
		n := 0
		for _, r := range gw.Requests() {
			if r == "POST /api/auth/login" {
				n++
			}
		}
		return n
	}
	polls := e.sum("unifi_flow_exporter_poll_duration_seconds_count")
	if polls < 15 {
		t.Fatalf("only %v polls ran: the test proves nothing", polls)
	}
	if n := logins(); n < 1 || n > 9 {
		t.Errorf("%d login attempts in %v polls: the back-off is not in effect", n, polls)
	}
	if got := e.sum("unifi_flow_exporter_poll_errors_total"); got < 15 {
		t.Errorf("poll errors = %v", got)
	}
	if strings.Contains(e.stderr.String(), "waiting 0s") {
		t.Error("the wait is logged as 0s")
	}
	if !strings.Contains(e.stderr.String(), "waiting ") {
		t.Errorf("refused polls do not log the remaining wait:\n%s", e.stderr.String())
	}

	gw.SetCredentials(gwUser, gwPass) // recovery
	waitFor(t, "the flows after the password became valid", func() bool { return loki.count() == 2 })
	if code := e.stop(); code != 0 {
		t.Errorf("exit code %d", code)
	}
}

func TestEndToEndPrivacyOptions(t *testing.T) {
	gw := fakegw.New(t)
	newFlows(gw, 1) // incoming; local end 10.0.0.20 / 02:00:00:00:00:20, outside end 198.51.100.7
	e := startStdout(t, gw, map[string]string{"UFE_HASH_KEY": "example-hash-key-privacy"},
		"--client-identity=hash", "--destinations=region-only")
	waitFor(t, "a line", func() bool { return len(e.stdoutLines()) >= 1 })
	_ = e.stop()
	out := e.stdout.String()
	for _, bad := range []string{"10.0.0.20", "02:00:00:00:00:20", "198.51.100.7", "host.example.com"} {
		if strings.Contains(out, bad) {
			t.Errorf("stdout contains %q:\n%s", bad, out)
		}
	}
	l := e.stdoutLines()[0]
	for _, k := range []string{"dst_ip", "dst_mac"} {
		if v, _ := l[k].(string); !strings.HasPrefix(v, "h:") {
			t.Errorf("%s = %v, want a hashed value", k, l[k])
		}
	}
	if _, ok := l["src_ip"]; ok {
		t.Error("src_ip present with destinations=region-only")
	}
	if l["src_region"] != "XX" {
		t.Errorf("src_region = %v", l["src_region"])
	}
}

func TestEndToEndAllowedFlows(t *testing.T) {
	cases := []struct {
		mode string
		want []string
	}{
		{"none", []string{"blocked-in"}},
		{"internet", []string{"allowed-out", "blocked-in"}},
		{"all", []string{"allowed-local", "allowed-out", "blocked-in"}},
	}
	for _, c := range cases {
		t.Run(c.mode, func(t *testing.T) {
			gw := fakegw.New(t)
			at := time.Now().Add(-40 * time.Second)
			mk := func(id, action, direction string) {
				f := fakegw.NewFlow(id, at, 1)
				f.Action, f.Direction = action, direction
				gw.Put(f)
			}
			mk("blocked-in", "blocked", "incoming")
			mk("allowed-out", "allowed", "outgoing")
			mk("allowed-local", "allowed", "local")
			e := startStdout(t, gw, nil, "--allowed-flows="+c.mode)
			e.waitPolls(4)
			_ = e.stop()
			var got []string
			for _, l := range e.stdoutLines() {
				got = append(got, l["flow_id"].(string))
			}
			sort.Strings(got)
			if strings.Join(got, ",") != strings.Join(c.want, ",") {
				t.Errorf("emitted %v, want %v", got, c.want)
			}
		})
	}
}

func TestEndToEndLokiLabels(t *testing.T) {
	gw := fakegw.New(t)
	loki := newFakeLoki(t, always204)
	newFlows(gw, 1, 1)
	e := start(t, gw, loki, "--loki-labels=env=home,cluster=example_1", "--loki-job=custom-job", "--site=default")
	waitFor(t, "2 lines", func() bool { return loki.count() == 2 })
	_ = e.stop()
	streams := loki.streamLabels()
	if len(streams) == 0 {
		t.Fatal("no streams")
	}
	for _, st := range streams {
		want := map[string]string{"env": "home", "cluster": "example_1", "job": "custom-job", "site": "default", "action": "blocked", "direction": "incoming"}
		for k, v := range want {
			if st[k] != v {
				t.Errorf("stream label %s = %q, want %q (labels %v)", k, st[k], v, st)
			}
		}
	}
}

// ---- API key authentication ----

const gwKey = "test-key-not-real"

// startKey runs the exporter with the stdout output and an API key (and no user name or password).
func startKey(t *testing.T, gw *fakegw.Server, envs map[string]string, extra ...string) *exporter {
	t.Helper()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, gw.CACertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	args := append([]string{
		"--unifi-url=" + gw.URL, "--unifi-ca-file=" + ca, "--listen=127.0.0.1:0",
		"--poll-interval=" + interval, "--output=stdout", "--log-level=debug",
	}, extra...)
	all := map[string]string{"UFE_UNIFI_API_KEY": gwKey}
	for k, v := range envs {
		all[k] = v
	}
	return startArgs(t, args, all)
}

const flowRequest = "POST /proxy/network/v2/api/site/default/traffic-flows"

func TestEndToEndAPIKey(t *testing.T) {
	gw := fakegw.New(t)
	gw.SetAPIKey(gwKey)
	newFlows(gw, 1, 1)
	e := startKey(t, gw, nil)
	waitFor(t, "2 lines", func() bool { return len(e.stdoutLines()) == 2 })
	e.waitPolls(3)
	_, metrics := e.get("/metrics")
	if code := e.stop(); code != 0 {
		t.Errorf("exit code %d", code)
	}
	reqs := gw.Requests()
	if len(reqs) == 0 {
		t.Fatal("no requests")
	}
	for _, r := range reqs {
		if r != flowRequest {
			t.Errorf("unexpected request %q: key mode must send only the flows request (no login, no logout)", r)
		}
	}
	for _, text := range []string{e.stderr.String(), e.stdout.String(), metrics} {
		if strings.Contains(text, gwKey) {
			t.Errorf("output contains the API key:\n%s", text)
		}
	}
}

func TestEndToEndAPIKeyFromFileWithNewline(t *testing.T) {
	gw := fakegw.New(t)
	gw.SetAPIKey(gwKey)
	newFlows(gw, 1)
	keyFile := filepath.Join(t.TempDir(), "api-key")
	if err := os.WriteFile(keyFile, []byte(gwKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, gw.CACertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	e := startArgs(t, []string{
		"--unifi-url=" + gw.URL, "--unifi-ca-file=" + ca, "--listen=127.0.0.1:0", "--poll-interval=" + interval, "--output=stdout",
	}, map[string]string{"UFE_UNIFI_API_KEY_FILE": keyFile})
	waitFor(t, "the flow", func() bool { return len(e.stdoutLines()) == 1 })
	_ = e.stop()
}

func TestEndToEndAPIKeyWrongKeyBacksOff(t *testing.T) {
	gw := fakegw.New(t)
	gw.SetAPIKey("test-key-other")
	newFlows(gw, 1)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, gw.CACertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	e := startArgs(t, []string{
		"--unifi-url=" + gw.URL, "--unifi-ca-file=" + ca, "--listen=127.0.0.1:0", "--poll-interval=50ms", "--output=stdout", "--log-level=debug",
	}, map[string]string{"UFE_UNIFI_API_KEY": gwKey})

	time.Sleep(1500 * time.Millisecond) // about 30 poll intervals
	polls := e.sum("unifi_flow_exporter_poll_duration_seconds_count")
	if polls < 15 {
		t.Fatalf("only %v polls ran: the test proves nothing", polls)
	}
	if n := len(gw.Requests()); n < 1 || n > 9 {
		t.Errorf("%d requests to the gateway in %v polls: the back-off is not in effect", n, polls)
	}
	if got := e.sum("unifi_flow_exporter_poll_errors_total"); got < 15 {
		t.Errorf("poll errors = %v", got)
	}
	logs := e.stderr.String()
	if !strings.Contains(logs, "API key") {
		t.Errorf("the log does not say the API key was refused:\n%s", logs)
	}
	for _, bad := range []string{gwKey, "test-key-other"} {
		if strings.Contains(logs, bad) {
			t.Errorf("logs contain a key %q:\n%s", bad, logs)
		}
	}
	for _, r := range gw.Requests() {
		if r != flowRequest {
			t.Errorf("unexpected request %q", r)
		}
	}
	gw.SetAPIKey(gwKey) // recovery
	waitFor(t, "the flow after the key became valid", func() bool { return len(e.stdoutLines()) == 1 })
	if code := e.stop(); code != 0 {
		t.Errorf("exit code %d", code)
	}
}

func TestAPIKeyConfigurationErrorsExitNonZero(t *testing.T) {
	base := map[string]string{"UFE_UNIFI_URL": "https://192.0.2.1"}
	cases := map[string]struct {
		extra map[string]string
		want  []string
	}{
		"both":    {map[string]string{"UFE_UNIFI_API_KEY": gwKey, "UFE_UNIFI_USERNAME": "u", "UFE_UNIFI_PASSWORD": gwPass}, []string{"UFE_UNIFI_API_KEY", "UFE_UNIFI_USERNAME", "UFE_UNIFI_PASSWORD"}},
		"neither": {nil, []string{"UFE_UNIFI_API_KEY", "UFE_UNIFI_USERNAME", "UFE_UNIFI_PASSWORD"}},
	}
	for name, c := range cases {
		envs := map[string]string{}
		for k, v := range base {
			envs[k] = v
		}
		for k, v := range c.extra {
			envs[k] = v
		}
		var out, errb syncBuf
		if code := run(context.Background(), nil, func(k string) string { return envs[k] }, &out, &errb); code != exitConfig {
			t.Errorf("%s: exit code %d, want %d", name, code, exitConfig)
		}
		for _, w := range c.want {
			if !strings.Contains(errb.String(), w) {
				t.Errorf("%s: stderr does not name %s: %q", name, w, errb.String())
			}
		}
		for _, secret := range []string{gwKey, gwPass} {
			if strings.Contains(errb.String(), secret) {
				t.Errorf("%s: stderr contains a secret: %q", name, errb.String())
			}
		}
	}
}

func TestPrintConfigHidesAPIKey(t *testing.T) {
	envs := map[string]string{"UFE_UNIFI_URL": "https://192.0.2.1", "UFE_UNIFI_API_KEY": gwKey}
	var out, errb syncBuf
	if code := run(context.Background(), []string{"--print-config"}, func(k string) string { return envs[k] }, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if strings.Contains(out.String(), gwKey) || !strings.Contains(out.String(), "unifi-api-key = ***") {
		t.Errorf("--print-config:\n%s", out.String())
	}
	out, errb = syncBuf{}, syncBuf{}
	run(context.Background(), []string{"--help"}, func(string) string { return "" }, &out, &errb)
	if strings.Contains(out.String(), gwKey) || !strings.Contains(out.String(), "UFE_UNIFI_API_KEY") {
		t.Errorf("--help does not document the key option or shows a key")
	}
}

func TestStartupLogMasksAPIKey(t *testing.T) {
	gw := fakegw.New(t)
	gw.SetAPIKey(gwKey)
	e := startKey(t, gw, nil)
	e.waitPolls(1)
	_ = e.stop()
	logs := e.stderr.String()
	if strings.Contains(logs, gwKey) || !strings.Contains(logs, `"unifi-api-key":"***"`) {
		t.Errorf("start-up log:\n%s", logs)
	}
}
