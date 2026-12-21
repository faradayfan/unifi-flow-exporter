// Command unifi-flow-exporter exports UniFi gateway traffic flows.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/faradayfan/unifi-flow-exporter/internal/config"
	"github.com/faradayfan/unifi-flow-exporter/internal/flow"
	"github.com/faradayfan/unifi-flow-exporter/internal/metrics"
	"github.com/faradayfan/unifi-flow-exporter/internal/poller"
	"github.com/faradayfan/unifi-flow-exporter/internal/sink"
	"github.com/faradayfan/unifi-flow-exporter/internal/unifi"
	"github.com/faradayfan/unifi-flow-exporter/internal/version"
)

const (
	exitConfig      = 2
	shutdownTimeout = 10 * time.Second
	maxAuthBackoff  = 30 * time.Minute
)

// shutdownGrace is how long a running poll may go on after the shutdown signal.
var shutdownGrace = shutdownTimeout // replaced in tests

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// After the first signal the default handling comes back, so a second
	// SIGINT or SIGTERM ends the process at once, even during the grace period.
	context.AfterFunc(ctx, stop)
	os.Exit(run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

// run is main without the process: it returns the exit code. Flow lines go to
// stdout (when that output is chosen), logs to stderr.
func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	cfg, err := config.Load(args, getenv, os.ReadFile)
	switch {
	case errors.Is(err, config.ErrHelp):
		_, _ = io.WriteString(stdout, config.Usage())
		return 0
	case err != nil:
		_, _ = fmt.Fprintf(stderr, "unifi-flow-exporter: configuration error: %v\n", err)
		return exitConfig
	case cfg.Version:
		_, _ = fmt.Fprintln(stdout, "unifi-flow-exporter", version.String())
		return 0
	case cfg.PrintConfig:
		_, _ = io.WriteString(stdout, cfg.Masked())
		return 0
	}

	log := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: logLevel(cfg.LogLevel)}))
	fail := func(what string, err error) int {
		log.Error(what, "error", sanitize(err))
		return exitConfig
	}
	log.Info("starting", append([]any{"version", version.String()}, cfg.LogPairs()...)...)
	if cfg.InsecureSkipVerify {
		log.Warn("certificate verification is off (unifi-insecure-skip-verify): the gateway's identity is not checked; prefer unifi-ca-file or unifi-cert-fingerprint")
	}

	client, err := unifi.New(unifi.Config{
		BaseURL: cfg.UnifiURL, PathPrefix: cfg.PathPrefix, Username: cfg.Username, Password: cfg.Password, APIKey: cfg.APIKey,
		CAFile: cfg.CAFile, ServerName: cfg.ServerName, CertFingerprint: cfg.CertFingerprint,
		InsecureSkipVerify: cfg.InsecureSkipVerify,
	})
	if err != nil {
		return fail("gateway client configuration failed", err)
	}
	m := metrics.New(version.String(), cfg.Outputs...)

	var sinks []sink.Sink
	for _, name := range cfg.Outputs {
		switch name {
		case "stdout":
			sinks = append(sinks, sink.NewStdout(stdout))
		case "loki":
			s, err := sink.NewLoki(sink.LokiConfig{
				URL: cfg.LokiURL, Job: cfg.LokiJob, Site: cfg.Site, StaticLabels: cfg.LokiLabels,
				BasicUser: cfg.LokiBasicUser, BasicPassword: cfg.LokiBasicPassword,
				BearerToken: cfg.LokiBearerToken, TenantID: cfg.LokiTenantID,
			})
			if err != nil {
				return fail("loki output configuration failed", err)
			}
			sinks = append(sinks, s)
		}
	}
	pipe := sink.NewPipeline(flow.Options{ClientIdentity: cfg.ClientIdentity, Destinations: cfg.Destinations, HashKey: cfg.HashKey},
		keepFunc(cfg.AllowedFlows), m, sinks...)

	src := newAuthBackoff(client, cfg.PollInterval, maxAuthBackoff, time.Now, log)
	p, err := poller.New(src, pipe, logRecorder{Recorder: m, log: log}, poller.Options{
		Site: cfg.Site, Interval: cfg.PollInterval, Settle: cfg.Settle, Watch: cfg.Watch,
		InitialLookback: cfg.InitialLookback, MaxLookback: cfg.MaxLookback, PageSize: cfg.PageSize,
		Actions: cfg.Actions, Risks: cfg.Risks, Directions: cfg.Directions, PolicyTypes: cfg.PolicyTypes,
		StatePath: cfg.StateFile, ShutdownGrace: shutdownGrace,
	})
	if err != nil {
		return fail("poller configuration failed", err)
	}

	mux := http.NewServeMux()
	mux.Handle("/metrics", m.Handler())
	mux.Handle("/healthz", m.Healthz())
	mux.Handle("/readyz", m.Readyz(3*cfg.PollInterval, time.Now))
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.Listen)
	if err != nil {
		return fail("cannot listen", err)
	}
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Info("listening", "addr", ln.Addr().String())

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	serveErr := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			serveErr <- err
			cancel()
		}
	}()
	// Returns when ctx is done and the running poll has finished, or after the
	// grace period.
	if err := p.Run(ctx); errors.Is(err, poller.ErrPollCancelled) {
		log.Info("the running poll did not finish within the shutdown grace period and was cancelled; its lines are sent again after a restart",
			"grace", shutdownGrace.String())
	}

	log.Info("shutting down")
	sctx, scancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer scancel()
	if err := client.Close(sctx); err != nil {
		log.Warn("logout failed", "error", sanitize(err))
	}
	if err := srv.Shutdown(sctx); err != nil {
		log.Warn("http shutdown incomplete", "error", sanitize(err))
	}
	wg.Wait()
	select {
	case err := <-serveErr:
		return fail("http server failed", err)
	default:
	}
	return 0
}

func logLevel(s string) slog.Level {
	var l slog.Level
	if err := l.UnmarshalText([]byte(s)); err != nil {
		return slog.LevelInfo
	}
	return l
}

// keepFunc returns the pipeline filter for --allowed-flows. With "internet" an
// allowed flow with direction local (traffic between internal networks) is
// dropped; the other modes need no filter.
func keepFunc(mode string) func(poller.Event) bool {
	if mode != "internet" {
		return nil
	}
	return func(ev poller.Event) bool {
		return !strings.EqualFold(ev.Flow.Action, "allowed") || !strings.EqualFold(ev.Flow.Direction, "local")
	}
}

// httpBody matches the response body an error message may carry after "HTTP nnn:".
var httpBody = regexp.MustCompile(`(?s)(HTTP \d{3}): .*`)

// sanitize returns an error's text without any response body, which could echo
// flow contents.
func sanitize(err error) string {
	if err == nil {
		return ""
	}
	return httpBody.ReplaceAllString(err.Error(), "$1")
}

// logRecorder logs failed polls; everything else goes to metrics only.
type logRecorder struct {
	poller.Recorder
	log *slog.Logger
}

func (r logRecorder) PollDone(d time.Duration, err error) {
	r.Recorder.PollDone(d, err)
	if err != nil {
		r.log.Warn("poll failed", "error", sanitize(err), "duration", d.String())
		return
	}
	r.log.Debug("poll ok", "duration", d.String())
}

func (r logRecorder) Dropped(reason string, n int) {
	r.Recorder.Dropped(reason, n)
	r.log.Warn("records not emitted", "reason", reason, "count", n)
}

func (r logRecorder) StateError(kind string) {
	r.Recorder.StateError(kind)
	r.log.Warn("state file problem", "kind", kind)
}

// authBackoff protects the account from lock-out: after the gateway refuses
// the credentials (or the API key), it is not contacted again until a wait has passed. The wait
// starts at base and doubles up to max; a successful call resets it.
type authBackoff struct {
	src       poller.Source
	base, max time.Duration
	now       func() time.Time
	log       *slog.Logger

	mu    sync.Mutex
	delay time.Duration
	next  time.Time
}

func newAuthBackoff(src poller.Source, base, max time.Duration, now func() time.Time, log *slog.Logger) *authBackoff {
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &authBackoff{src: src, base: base, max: max, now: now, log: log}
}

func (a *authBackoff) Flows(ctx context.Context, site string, q unifi.Query) (unifi.Page, error) {
	a.mu.Lock()
	if wait := a.next.Sub(a.now()); wait > 0 {
		a.mu.Unlock()
		return unifi.Page{}, fmt.Errorf("%w: waiting %s before the next attempt", unifi.ErrAuth, roundWait(wait))
	}
	a.mu.Unlock()

	page, err := a.src.Flows(ctx, site, q)

	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case err == nil:
		a.delay, a.next = 0, time.Time{}
	case errors.Is(err, unifi.ErrAuth):
		if a.delay == 0 {
			a.delay = a.base
		} else {
			a.delay = min(a.delay*2, a.max)
		}
		a.next = a.now().Add(a.delay)
		a.log.Warn("gateway refused or rate-limited the credentials; the next attempt waits", "wait", a.delay.String())
	}
	return page, err
}

// roundWait rounds a remaining wait for display, never down to zero.
func roundWait(d time.Duration) time.Duration {
	if d >= 10*time.Second {
		return d.Round(time.Second)
	}
	return (d + time.Millisecond - 1).Truncate(time.Millisecond) // round up: never "0s"
}
