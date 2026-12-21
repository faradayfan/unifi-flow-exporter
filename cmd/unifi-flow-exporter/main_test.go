package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faradayfan/unifi-flow-exporter/internal/fakegw"
	"github.com/faradayfan/unifi-flow-exporter/internal/poller"
	"github.com/faradayfan/unifi-flow-exporter/internal/unifi"
)

type stubSource struct {
	calls int
	err   error
}

func (s *stubSource) Flows(context.Context, string, unifi.Query) (unifi.Page, error) {
	s.calls++
	return unifi.Page{}, s.err
}

func TestAuthBackoff(t *testing.T) {
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	src := &stubSource{err: unifi.ErrAuth}
	g := newAuthBackoff(src, time.Minute, 30*time.Minute, func() time.Time { return now }, nil)
	call := func() error { _, err := g.Flows(context.Background(), "default", unifi.Query{}); return err }

	if err := call(); !errors.Is(err, unifi.ErrAuth) || src.calls != 1 {
		t.Fatalf("first call: %v, calls %d", err, src.calls)
	}
	// during the wait the gateway is not contacted, and the answer is still ErrAuth
	now = now.Add(30 * time.Second)
	if err := call(); !errors.Is(err, unifi.ErrAuth) || src.calls != 1 {
		t.Fatalf("within the first wait: %v, calls %d", err, src.calls)
	}
	// after one interval: a second attempt, then the wait doubles
	now = now.Add(31 * time.Second)
	_ = call()
	if src.calls != 2 {
		t.Fatalf("calls = %d, want 2", src.calls)
	}
	now = now.Add(time.Minute + time.Second)
	_ = call()
	if src.calls != 2 {
		t.Fatalf("a wait of 2 min was not honoured: calls = %d", src.calls)
	}
	now = now.Add(time.Minute)
	_ = call()
	if src.calls != 3 {
		t.Fatalf("calls = %d, want 3", src.calls)
	}
	// the wait is capped at 30 minutes
	for i := 0; i < 10; i++ {
		now = now.Add(31 * time.Minute)
		_ = call()
	}
	before := src.calls
	now = now.Add(29 * time.Minute)
	_ = call()
	if src.calls != before {
		t.Fatal("capped wait not honoured")
	}
	now = now.Add(2 * time.Minute)
	_ = call()
	if src.calls != before+1 {
		t.Fatalf("calls = %d, want %d after the 30 minute cap", src.calls, before+1)
	}
	// success resets: other errors do not start the wait
	src.err = nil
	now = now.Add(31 * time.Minute)
	if err := call(); err != nil {
		t.Fatal(err)
	}
	src.err = errors.New("network down")
	_ = call()
	_ = call()
	if src.calls != before+4 {
		t.Fatalf("non-auth errors must not back off: calls = %d", src.calls)
	}
	src.err = unifi.ErrAuth
	_ = call()
	now = now.Add(61 * time.Second)
	_ = call()
	if src.calls != before+6 {
		t.Fatalf("after a reset the wait starts again at one interval: calls = %d", src.calls)
	}
}

func TestKeepForAllowedFlows(t *testing.T) {
	ev := func(action, direction string) poller.Event {
		return poller.Event{Flow: unifi.Flow{Action: action, Direction: direction}}
	}
	if keepFunc("none") != nil || keepFunc("all") != nil {
		t.Error("none and all need no filter")
	}
	k := keepFunc("internet")
	cases := []struct {
		ev   poller.Event
		want bool
	}{
		{ev("allowed", "local"), false},
		{ev("ALLOWED", "Local"), false},
		{ev("allowed", "outgoing"), true},
		{ev("allowed", "incoming"), true},
		{ev("blocked", "local"), true},
	}
	for _, c := range cases {
		if got := k(c.ev); got != c.want {
			t.Errorf("%s/%s: keep = %v, want %v", c.ev.Flow.Action, c.ev.Flow.Direction, got, c.want)
		}
	}
}

func TestAuthBackoffLogsTheRemainingWait(t *testing.T) {
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	src := &stubSource{err: unifi.ErrAuth}
	g := newAuthBackoff(src, time.Minute, 30*time.Minute, func() time.Time { return now }, nil)
	call := func() error { _, err := g.Flows(context.Background(), "default", unifi.Query{}); return err }
	_ = call()
	now = now.Add(20 * time.Second)
	if err := call(); err == nil || !strings.Contains(err.Error(), "waiting 40s") {
		t.Errorf("err = %v, want the remaining 40s", err)
	}
	now = now.Add(39*time.Second + 600*time.Millisecond)
	if err := call(); err == nil || !strings.Contains(err.Error(), "waiting 400ms") || strings.Contains(err.Error(), "waiting 0s") {
		t.Errorf("err = %v, want the remaining 400ms", err)
	}
}

// A login answered 429 joins the same back-off as 401 and 403: a rate-limited
// or locked-out account is not tried again every poll.
func TestAuthBackoffCoversLogin429(t *testing.T) {
	var logins atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/auth/login" {
			logins.Add(1)
		}
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	t.Cleanup(srv.Close)
	c, err := unifi.New(unifi.Config{BaseURL: srv.URL, Username: "example-user", Password: "example-pass", InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	g := newAuthBackoff(c, time.Minute, 30*time.Minute, func() time.Time { return now }, nil)
	for i := 0; i < 5; i++ {
		_, err := g.Flows(context.Background(), "default", unifi.Query{})
		if err == nil {
			t.Fatal("expected an error")
		}
		now = now.Add(10 * time.Second)
	}
	if n := logins.Load(); n != 1 {
		t.Fatalf("%d login attempts in 50 seconds, want 1 (back-off)", n)
	}
}

// A gateway that rate-limits the flow request is not asked again every poll:
// the 429 joins the back-off (#4).
func TestAuthBackoffCoversFlow429(t *testing.T) {
	gw := fakegw.New(t)
	gw.SetCredentials("example-user", "example-pass")
	gw.FailNext(1000, http.StatusTooManyRequests)
	c, err := unifi.New(unifi.Config{BaseURL: gw.URL, PathPrefix: "/proxy/network",
		Username: "example-user", Password: "example-pass", InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	g := newAuthBackoff(c, time.Minute, 30*time.Minute, func() time.Time { return now }, nil)
	for i := 0; i < 5; i++ {
		if _, err := g.Flows(context.Background(), "default", unifi.Query{}); !errors.Is(err, unifi.ErrAuth) {
			t.Fatalf("attempt %d: err = %v, want ErrAuth", i, err)
		}
		now = now.Add(10 * time.Second)
	}
	flows := 0
	for _, r := range gw.Requests() {
		if strings.HasSuffix(r, "/traffic-flows") {
			flows++
		}
	}
	if flows != 1 {
		t.Fatalf("%d flow requests in 50 seconds, want 1 (back-off): %v", flows, gw.Requests())
	}
}

// The reason for an unexpected response shape must reach the log; a real
// response body must not.
func TestPollFailureLogKeepsShapeReasonAndStripsBodies(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/auth/login" {
			w.Header().Set("X-Csrf-Token", "token")
			return
		}
		_, _ = w.Write([]byte(`{"flows":[]}`))
	}))
	t.Cleanup(srv.Close)
	c, err := unifi.New(unifi.Config{BaseURL: srv.URL, Username: "example-user", Password: "example-pass", InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	_, shapeErr := c.Flows(context.Background(), "default", unifi.Query{})
	var buf bytes.Buffer
	rec := logRecorder{Recorder: poller.NopRecorder{}, log: slog.New(slog.NewJSONHandler(&buf, nil))}
	rec.PollDone(time.Second, shapeErr)
	if !strings.Contains(buf.String(), "unexpected response shape") || !strings.Contains(buf.String(), "HTTP 200") {
		t.Errorf("log lacks the reason: %s", buf.String())
	}
	buf.Reset()
	rec.PollDone(time.Second, &unifi.APIError{Status: 500, Body: "example-secret-body"})
	if strings.Contains(buf.String(), "example-secret-body") || !strings.Contains(buf.String(), "HTTP 500") {
		t.Errorf("body not stripped: %s", buf.String())
	}
}
