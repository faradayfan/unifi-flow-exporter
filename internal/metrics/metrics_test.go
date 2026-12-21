package metrics

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/faradayfan/unifi-flow-exporter/internal/poller"
	"github.com/faradayfan/unifi-flow-exporter/internal/sink"
	"github.com/faradayfan/unifi-flow-exporter/internal/unifi"
)

func ev(update bool, delta int, dir string, src, dst string) poller.Event {
	return poller.Event{Site: "default", CountDelta: delta, Update: update, Flow: unifi.Flow{
		ID: "x", Action: "blocked", Direction: dir, Risk: "low",
		Source:      unifi.Endpoint{Region: src},
		Destination: unifi.Endpoint{Region: dst},
		Policies:    []unifi.Policy{{Type: "T", InternalType: "I"}},
	}}
}

func TestCountersFromEvents(t *testing.T) {
	m := New("test")
	m.ObserveEvents([]poller.Event{ev(false, 4, "outgoing", "", "DE")})
	check := func(name string, want float64) {
		t.Helper()
		if v := sumOf(t, m, name); v != want {
			t.Errorf("%s = %v, want %v", name, v, want)
		}
	}
	check("unifi_flow_records_total", 1)
	check("unifi_flow_connections_total", 4)
	m.ObserveEvents([]poller.Event{ev(true, 3, "outgoing", "", "DE")})
	check("unifi_flow_records_total", 1)
	check("unifi_flow_connections_total", 7)
}

func sumOf(t *testing.T, m *Metrics, name string) float64 {
	t.Helper()
	fams, err := m.reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var sum float64
	for _, f := range fams {
		if f.GetName() == name {
			for _, mm := range f.GetMetric() {
				sum += mm.GetCounter().GetValue()
			}
		}
	}
	return sum
}

func TestRegionIsOutsideEnd(t *testing.T) {
	m := New("test")
	m.ObserveEvents([]poller.Event{
		ev(false, 2, "outgoing", "SRC", "DST"),
		ev(false, 3, "INCOMING", "SRC", "DST"),
		ev(false, 5, "outgoing", "SRC", ""),
		ev(false, 7, "other", "SRC", "DST"),
	})
	want := map[string]float64{"DST": 2, "SRC": 3, "unknown": 12}
	fams, _ := m.reg.Gather()
	got := map[string]float64{}
	for _, f := range fams {
		if f.GetName() != "unifi_flow_connections_by_region_total" {
			continue
		}
		for _, mm := range f.GetMetric() {
			for _, l := range mm.GetLabel() {
				if l.GetName() == "region" {
					got[l.GetValue()] += mm.GetCounter().GetValue()
				}
			}
		}
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("regions = %v, want %v", got, want)
	}
}

func TestReadyz(t *testing.T) {
	m := New("test")
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	h := m.Readyz(3*time.Minute, func() time.Time { return now })
	code := func() int {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/readyz", nil))
		return rr.Code
	}
	if c := code(); c != 503 {
		t.Fatalf("before poll: %d", c)
	}
	m.now = func() time.Time { return now }
	m.PollDone(time.Second, errors.New("x"))
	if c := code(); c != 503 {
		t.Fatalf("after failed poll: %d", c)
	}
	m.PollDone(time.Second, nil)
	if c := code(); c != 200 {
		t.Fatalf("after poll: %d", c)
	}
	now = now.Add(4 * time.Minute)
	if c := code(); c != 503 {
		t.Fatalf("after maxAge: %d", c)
	}
	rr := httptest.NewRecorder()
	m.Healthz().ServeHTTP(rr, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/healthz", nil))
	if rr.Code != 200 {
		t.Errorf("healthz %d", rr.Code)
	}
}

func TestPollErrorKinds(t *testing.T) {
	m := New("test")
	m.PollDone(time.Second, fmt.Errorf("poller: %w", fmt.Errorf("%w: no", unifi.ErrAuth)))
	m.PollDone(time.Second, fmt.Errorf("poller: %w", &unifi.APIError{Status: 500}))
	m.PollDone(time.Second, fmt.Errorf("poller: emitting: %w", fmt.Errorf("%w: x", sink.ErrOutput)))
	m.PollDone(time.Second, errors.New("dial tcp"))
	for _, k := range []string{"auth", "api", "output", "network"} {
		if v := labelled(t, m, "unifi_flow_exporter_poll_errors_total", "kind", k); v != 1 {
			t.Errorf("kind %s = %v", k, v)
		}
	}
}

func TestMetricsServeAndOps(t *testing.T) {
	m := New("v9")
	m.Dropped("truncated", 2)
	m.StateError("corrupt")
	m.OutputError("loki")
	m.LinesWritten("loki", 5)
	m.NewestRecord(time.Unix(1000, 0))
	rr := httptest.NewRecorder()
	m.Handler().ServeHTTP(rr, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/metrics", nil))
	body := rr.Body.String()
	for _, want := range []string{
		`unifi_flow_exporter_dropped_total{reason="truncated"} 2`,
		`unifi_flow_exporter_state_errors_total{kind="corrupt"} 1`,
		`unifi_flow_exporter_output_errors_total{sink="loki"} 1`,
		`unifi_flow_exporter_lines_total{sink="loki"} 5`,
		`unifi_flow_exporter_newest_record_timestamp_seconds 1000`,
		`unifi_flow_exporter_build_info{version="v9"} 1`,
		`unifi_flow_exporter_poll_duration_seconds_bucket`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestNoPerClientLabels(t *testing.T) {
	m := New("test")
	m.ObserveEvents([]poller.Event{ev(false, 1, "outgoing", "", "DE")})
	m.PollDone(time.Second, nil)
	m.PollDone(time.Second, errors.New("x"))
	m.Dropped("no_id", 1)
	m.StateError("write")
	m.OutputError("loki")
	m.LinesWritten("stdout", 1)
	fams, err := m.reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fams {
		for _, mm := range f.GetMetric() {
			for _, l := range mm.GetLabel() {
				switch l.GetName() {
				case "mac", "ip", "name", "domain", "src_mac", "src_name", "src_ip", "dst_ip":
					t.Errorf("%s has forbidden label %s", f.GetName(), l.GetName())
				}
			}
		}
	}
}

func labelled(t *testing.T, m *Metrics, name, label, value string) float64 {
	t.Helper()
	fams, err := m.reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fams {
		if f.GetName() != name {
			continue
		}
		for _, mm := range f.GetMetric() {
			for _, l := range mm.GetLabel() {
				if l.GetName() == label && l.GetValue() == value {
					return mm.GetCounter().GetValue()
				}
			}
		}
	}
	return 0
}

func TestNonPositiveDeltaDoesNotPanic(t *testing.T) {
	m := New("test")
	m.ObserveEvents([]poller.Event{ev(true, 0, "outgoing", "", "DE"), ev(true, -3, "outgoing", "", "DE")})
	if v := sumOf(t, m, "unifi_flow_connections_total"); v != 0 {
		t.Errorf("connections = %v", v)
	}
	if v := sumOf(t, m, "unifi_flow_connections_by_region_total"); v != 0 {
		t.Errorf("by region = %v", v)
	}
}

func scrape(t *testing.T, m *Metrics) string {
	t.Helper()
	rr := httptest.NewRecorder()
	m.Handler().ServeHTTP(rr, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/metrics", nil))
	return rr.Body.String()
}

// Every fixed label value exists at 0 from the start, so increase() and rate()
// see the first error (#8).
func TestFixedSeriesExistAtZero(t *testing.T) {
	body := scrape(t, New("test", "stdout", "loki"))
	var want []string
	for _, k := range []string{"auth", "api", "output", "network"} {
		want = append(want, `unifi_flow_exporter_poll_errors_total{kind="`+k+`"} 0`)
	}
	for _, r := range []string{"truncated", "capped", "no_id", "count_decreased"} {
		want = append(want, `unifi_flow_exporter_dropped_total{reason="`+r+`"} 0`)
	}
	for _, k := range []string{"corrupt", "write"} {
		want = append(want, `unifi_flow_exporter_state_errors_total{kind="`+k+`"} 0`)
	}
	for _, s := range []string{"stdout", "loki"} {
		want = append(want, `unifi_flow_exporter_output_errors_total{sink="`+s+`"} 0`,
			`unifi_flow_exporter_lines_total{sink="`+s+`"} 0`)
	}
	for _, w := range want {
		if !strings.Contains(body, w+"\n") {
			t.Errorf("missing %q", w)
		}
	}
	// Only the outputs in use get per-sink series.
	if body := scrape(t, New("test", "stdout")); strings.Contains(body, `sink="loki"`) {
		t.Error("a series for an output that is not configured")
	}
}

// Only the first policy of a record labels it (#8).
func TestOnlyTheFirstPolicyLabels(t *testing.T) {
	m := New("test")
	e := ev(false, 2, "outgoing", "", "DE")
	e.Flow.Policies = []unifi.Policy{{Type: "FIRST", InternalType: "first"}, {Type: "SECOND", InternalType: "second"}}
	m.ObserveEvents([]poller.Event{e})
	body := scrape(t, m)
	if !strings.Contains(body, `policy_internal_type="first",policy_type="FIRST"`) {
		t.Errorf("the first policy does not label the record:\n%s", body)
	}
	if strings.Contains(body, "SECOND") || strings.Contains(body, `"second"`) {
		t.Errorf("the second policy labels a series:\n%s", body)
	}
}

// Empty labels read "unknown", never an empty value (#8).
func TestEmptyLabelsAreUnknown(t *testing.T) {
	m := New("test")
	m.ObserveEvents([]poller.Event{{CountDelta: 1, Flow: unifi.Flow{ID: "x"}}})
	body := scrape(t, m)
	for _, w := range []string{
		`unifi_flow_records_total{action="unknown",direction="unknown",policy_internal_type="unknown",policy_type="unknown",risk="unknown",site="unknown"} 1`,
		`unifi_flow_connections_by_region_total{action="unknown",direction="unknown",region="unknown",site="unknown"} 1`,
	} {
		if !strings.Contains(body, w+"\n") {
			t.Errorf("missing %q in:\n%s", w, body)
		}
	}
	if strings.Contains(body, `=""`) {
		t.Errorf("an empty label value:\n%s", body)
	}
}

// Ready while the last success is at most maxAge old, not ready one moment
// later (#8).
func TestReadyzBoundary(t *testing.T) {
	m := New("test")
	last := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return last }
	m.PollDone(time.Second, nil)
	for _, c := range []struct {
		age  time.Duration
		want int
	}{{0, 200}, {3 * time.Minute, 200}, {3*time.Minute + time.Nanosecond, 503}, {time.Hour, 503}} {
		now := last.Add(c.age)
		rr := httptest.NewRecorder()
		m.Readyz(3*time.Minute, func() time.Time { return now }).
			ServeHTTP(rr, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/readyz", nil))
		if rr.Code != c.want {
			t.Errorf("age %s: %d, want %d", c.age, rr.Code, c.want)
		}
	}
}

// The help text says that a retried batch is counted again (#8).
func TestLinesHelpExplainsRetries(t *testing.T) {
	body := scrape(t, New("test", "loki"))
	for _, ln := range strings.Split(body, "\n") {
		if strings.HasPrefix(ln, "# HELP unifi_flow_exporter_lines_total ") {
			if !strings.Contains(ln, "again") {
				t.Errorf("help does not mention retries: %s", ln)
			}
			return
		}
	}
	t.Error("no help line for lines_total")
}
