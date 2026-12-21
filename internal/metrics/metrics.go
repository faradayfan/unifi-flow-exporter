// Package metrics exposes Prometheus metrics and the health endpoints.
package metrics

import (
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/faradayfan/unifi-flow-exporter/internal/poller"
	"github.com/faradayfan/unifi-flow-exporter/internal/sink"
	"github.com/faradayfan/unifi-flow-exporter/internal/unifi"
)

const ns = "unifi_flow_"

var (
	recordLabels = []string{"site", "action", "direction", "risk", "policy_type", "policy_internal_type"}
	regionLabels = []string{"site", "action", "direction", "region"}

	// The fixed label values, created at 0 by New so that increase() and
	// rate() see the first occurrence.
	pollErrorKinds  = []string{"auth", "api", "output", "network"}
	droppedReasons  = []string{"truncated", "capped", "no_id", "count_decreased"}
	stateErrorKinds = []string{"corrupt", "write"}
)

// Metrics holds the exporter's metrics in its own registry. It implements
// poller.Recorder and sink.OutputRecorder.
type Metrics struct {
	reg *prometheus.Registry

	records, connections, byRegion      *prometheus.CounterVec
	pollErrors, dropped, outErrs, lines *prometheus.CounterVec
	stateErrors                         *prometheus.CounterVec
	pollDuration                        prometheus.Histogram
	lastSuccess, newest                 prometheus.Gauge
	now                                 func() time.Time
	mu                                  sync.Mutex
	lastOK                              time.Time
}

var (
	_ poller.Recorder     = (*Metrics)(nil)
	_ sink.OutputRecorder = (*Metrics)(nil)
)

// New returns Metrics with its own registry and the build_info gauge set. The
// error and drop counters are created at 0 for every fixed label value, and the
// per-output counters for each name in sinks.
func New(version string, sinks ...string) *Metrics {
	m := &Metrics{reg: prometheus.NewRegistry(), now: time.Now}
	cv := func(name, help string, labels ...string) *prometheus.CounterVec {
		c := prometheus.NewCounterVec(prometheus.CounterOpts{Name: name, Help: help}, labels)
		m.reg.MustRegister(c)
		return c
	}
	m.records = cv(ns+"records_total", "Records seen for the first time.", recordLabels...)
	m.connections = cv(ns+"connections_total", "Connections (sum of count deltas).", recordLabels...)
	m.byRegion = cv(ns+"connections_by_region_total", "Connections by region of the outside end.", regionLabels...)
	m.pollErrors = cv(ns+"exporter_poll_errors_total", "Failed polls by kind.", "kind")
	m.dropped = cv(ns+"exporter_dropped_total", "Records not emitted, by reason. truncated and capped count polls that lost an unknown number of records; no_id counts a record without an id on every poll that reads it.", "reason")
	m.outErrs = cv(ns+"exporter_output_errors_total", "Failed writes by sink.", "sink")
	m.lines = cv(ns+"exporter_lines_total", "Lines written by sink. A batch that is retried because another output failed is counted again.", "sink")
	m.stateErrors = cv(ns+"exporter_state_errors_total", "State file errors by kind.", "kind")
	m.pollDuration = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name: ns + "exporter_poll_duration_seconds", Help: "Duration of one poll.", Buckets: prometheus.DefBuckets})
	m.lastSuccess = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: ns + "exporter_last_success_timestamp_seconds", Help: "Unix time of the last successful poll."})
	m.newest = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: ns + "exporter_newest_record_timestamp_seconds", Help: "Unix time of the newest record read."})
	build := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: ns + "exporter_build_info", Help: "Build information."}, []string{"version"})
	m.reg.MustRegister(m.pollDuration, m.lastSuccess, m.newest, build)
	build.WithLabelValues(version).Set(1)
	for _, k := range pollErrorKinds {
		m.pollErrors.WithLabelValues(k)
	}
	for _, r := range droppedReasons {
		m.dropped.WithLabelValues(r)
	}
	for _, k := range stateErrorKinds {
		m.stateErrors.WithLabelValues(k)
	}
	for _, s := range sinks {
		m.outErrs.WithLabelValues(s)
		m.lines.WithLabelValues(s)
	}
	return m
}

// Handler serves /metrics.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{})
}

// Healthz answers 200 as long as the process runs.
func (m *Metrics) Healthz() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
}

// Readyz answers 200 if the last successful poll was within maxAge, else 503.
func (m *Metrics) Readyz(maxAge time.Duration, now func() time.Time) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		m.mu.Lock()
		last := m.lastOK
		m.mu.Unlock()
		if last.IsZero() || now().Sub(last) > maxAge {
			http.Error(w, "no recent successful poll", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

// ObserveEvents counts delivered events: a record per first sight, and the
// count delta of every event as connections.
func (m *Metrics) ObserveEvents(evs []poller.Event) {
	for _, ev := range evs {
		f := ev.Flow
		var ptype, itype string
		if len(f.Policies) > 0 {
			ptype, itype = f.Policies[0].Type, f.Policies[0].InternalType
		}
		lv := []string{orUnknown(ev.Site), orUnknown(f.Action), orUnknown(f.Direction), orUnknown(f.Risk), orUnknown(ptype), orUnknown(itype)}
		if !ev.Update {
			m.records.WithLabelValues(lv...).Inc()
		}
		if ev.CountDelta <= 0 {
			continue // a counter cannot decrease; the poller never sends this
		}
		m.connections.WithLabelValues(lv...).Add(float64(ev.CountDelta))
		m.byRegion.WithLabelValues(lv[0], lv[1], lv[2], outsideRegion(f)).Add(float64(ev.CountDelta))
	}
}

// outsideRegion is the region of the destination on an outgoing flow and of
// the source on an incoming one; anything else is unknown.
func outsideRegion(f unifi.Flow) string {
	switch {
	case strings.EqualFold(f.Direction, "outgoing"):
		return orUnknown(f.Destination.Region)
	case strings.EqualFold(f.Direction, "incoming"):
		return orUnknown(f.Source.Region)
	}
	return "unknown"
}

// PollDone records a poll's duration and outcome.
func (m *Metrics) PollDone(d time.Duration, err error) {
	m.pollDuration.Observe(d.Seconds())
	if err == nil {
		t := m.now()
		m.mu.Lock()
		m.lastOK = t
		m.mu.Unlock()
		m.lastSuccess.Set(float64(t.UnixNano()) / 1e9)
		return
	}
	var api *unifi.APIError
	switch {
	case errors.Is(err, unifi.ErrAuth):
		m.pollErrors.WithLabelValues("auth").Inc()
	case errors.As(err, &api):
		m.pollErrors.WithLabelValues("api").Inc()
	case errors.Is(err, sink.ErrOutput):
		m.pollErrors.WithLabelValues("output").Inc()
	default:
		m.pollErrors.WithLabelValues("network").Inc()
	}
}

// Dropped counts records not emitted.
func (m *Metrics) Dropped(reason string, n int) { m.dropped.WithLabelValues(reason).Add(float64(n)) }

// StateError counts a state file problem.
func (m *Metrics) StateError(kind string) { m.stateErrors.WithLabelValues(kind).Inc() }

// NewestRecord sets the newest record's time.
func (m *Metrics) NewestRecord(t time.Time) { m.newest.Set(float64(t.UnixNano()) / 1e9) }

// OutputError counts a failed write.
func (m *Metrics) OutputError(s string) { m.outErrs.WithLabelValues(s).Inc() }

// LinesWritten counts lines delivered to a sink.
func (m *Metrics) LinesWritten(s string, n int) { m.lines.WithLabelValues(s).Add(float64(n)) }
