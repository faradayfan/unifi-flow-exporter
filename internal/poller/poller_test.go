package poller

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faradayfan/unifi-flow-exporter/internal/fakegw"
	"github.com/faradayfan/unifi-flow-exporter/internal/unifi"
)

var t0 = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type recEmitter struct {
	mu     sync.Mutex
	fail   bool
	calls  int
	events []Event // delivered only
}

func (e *recEmitter) Emit(_ context.Context, evs []Event) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.calls++
	if e.fail {
		return errors.New("output down")
	}
	e.events = append(e.events, evs...)
	return nil
}

func (e *recEmitter) setFail(v bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.fail = v
}

func (e *recEmitter) take() []Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := e.events
	e.events = nil
	return out
}

// gateEmitter blocks its first Emit until release is closed or ctx is done,
// and closes entered when that Emit starts.
type gateEmitter struct {
	recEmitter
	entered, release chan struct{}
	once             sync.Once
}

func newGateEmitter() *gateEmitter {
	return &gateEmitter{entered: make(chan struct{}), release: make(chan struct{})}
}

func (g *gateEmitter) Emit(ctx context.Context, evs []Event) error {
	g.once.Do(func() { close(g.entered) })
	select {
	case <-g.release:
	case <-ctx.Done():
		return ctx.Err()
	}
	return g.recEmitter.Emit(ctx, evs)
}

type recRecorder struct {
	mu       sync.Mutex
	dropped  map[string]int
	stateEr  map[string]int
	pollErrs int
}

func (r *recRecorder) PollDone(_ time.Duration, err error) {
	if err != nil {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.pollErrs++
	}
}

func (r *recRecorder) pollErrN() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.pollErrs
}
func (r *recRecorder) NewestRecord(time.Time) {}
func (r *recRecorder) Dropped(reason string, n int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.dropped == nil {
		r.dropped = map[string]int{}
	}
	r.dropped[reason] += n
}
func (r *recRecorder) StateError(kind string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stateEr == nil {
		r.stateEr = map[string]int{}
	}
	r.stateEr[kind]++
}
func (r *recRecorder) droppedN(reason string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.dropped[reason]
}
func (r *recRecorder) stateErrN(kind string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stateEr[kind]
}

type harness struct {
	t   *testing.T
	gw  *fakegw.Server
	cl  *unifi.Client
	clk *clock
	out *recEmitter
	rec *recRecorder
	p   *Poller
}

func opts(clk *clock, statePath string) Options {
	return Options{
		Site: "default", Interval: time.Minute, Settle: 15 * time.Second, Watch: 30 * time.Minute,
		InitialLookback: 5 * time.Minute, MaxLookback: time.Hour, PageSize: 1000,
		StatePath: statePath, Now: clk.Now,
	}
}

func newHarness(t *testing.T, statePath string) *harness {
	t.Helper()
	gw := fakegw.New(t)
	cl, err := unifi.New(unifi.Config{
		BaseURL: gw.URL, PathPrefix: "/proxy/network", Username: "example-user", Password: "example-pass",
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, gw: gw, cl: cl, clk: &clock{t: t0}, out: &recEmitter{}, rec: &recRecorder{}}
	h.restart(statePath)
	return h
}

// restart builds a fresh Poller (a "new process") over the same gateway and clock.
func (h *harness) restart(statePath string) {
	h.t.Helper()
	p, err := New(h.cl, h.out, h.rec, opts(h.clk, statePath))
	if err != nil {
		h.t.Fatal(err)
	}
	h.p = p
}

func (h *harness) poll() Stats {
	h.t.Helper()
	s, err := h.p.PollOnce(context.Background())
	if err != nil {
		h.t.Fatalf("PollOnce: %v", err)
	}
	return s
}

func (h *harness) put(id string, ago time.Duration, count int) {
	h.gw.Put(fakegw.NewFlow(id, h.clk.Now().Add(-ago), count))
}

func TestFirstPollEmitsOnlyInitialLookback(t *testing.T) {
	h := newHarness(t, "")
	h.put("new", 2*time.Minute, 3)
	h.put("old", 20*time.Minute, 3)
	h.poll()
	evs := h.out.take()
	if len(evs) != 1 || evs[0].Flow.ID != "new" || evs[0].CountDelta != 3 || evs[0].Update {
		t.Fatalf("events = %+v", evs)
	}
}

func TestSecondPollEmitsNothingWhenUnchanged(t *testing.T) {
	h := newHarness(t, "")
	h.put("a", 2*time.Minute, 2)
	h.poll()
	h.out.take()
	calls := h.out.calls
	h.clk.Advance(time.Minute)
	s := h.poll()
	if evs := h.out.take(); len(evs) != 0 || h.out.calls != calls || s.Emitted != 0 {
		t.Fatalf("events=%+v calls %d->%d stats=%+v", evs, calls, h.out.calls, s)
	}
}

func TestCountGrowthEmitsUpdateWithDelta(t *testing.T) {
	h := newHarness(t, "")
	var got []Event
	for _, c := range []int{2, 5, 9} {
		h.gw.Put(fakegw.NewFlow("a", t0.Add(-2*time.Minute), c)) // same Time: the gateway never changes it
		h.poll()
		got = append(got, h.out.take()...)
		h.clk.Advance(time.Minute)
	}
	want := []struct {
		d int
		u bool
	}{{2, false}, {3, true}, {4, true}}
	if len(got) != 3 {
		t.Fatalf("events = %+v", got)
	}
	sum := 0
	for i, w := range want {
		if got[i].CountDelta != w.d || got[i].Update != w.u {
			t.Errorf("event %d = delta %d update %v, want %+v", i, got[i].CountDelta, got[i].Update, w)
		}
		sum += got[i].CountDelta
	}
	if sum != 9 {
		t.Errorf("sum = %d, want 9", sum)
	}
}

func TestOtherFieldChangeAloneEmitsNothing(t *testing.T) {
	h := newHarness(t, "")
	f := fakegw.NewFlow("a", t0.Add(-2*time.Minute), 4)
	h.gw.Put(f)
	h.poll()
	h.out.take()
	h.clk.Advance(time.Minute)
	f.End = f.End.Add(30 * time.Second)
	f.BytesTotal += 5000
	h.gw.Put(f)
	h.poll()
	if evs := h.out.take(); len(evs) != 0 {
		t.Fatalf("events = %+v", evs)
	}
}

func TestCountDecreaseEmitsNothingAndResets(t *testing.T) {
	h := newHarness(t, "")
	var got []Event
	for _, c := range []int{5, 3, 4} {
		h.gw.Put(fakegw.NewFlow("a", t0.Add(-2*time.Minute), c))
		h.poll()
		got = append(got, h.out.take()...)
		h.clk.Advance(time.Minute)
	}
	if len(got) != 2 || got[0].CountDelta != 5 || got[1].CountDelta != 1 || !got[1].Update {
		t.Fatalf("events = %+v", got)
	}
	if n := h.rec.droppedN("count_decreased"); n != 1 {
		t.Errorf("count_decreased = %d, want 1", n)
	}
}

func TestRecordOlderThanFloorIgnored(t *testing.T) {
	h := newHarness(t, "")
	h.gw.Put(fakegw.NewFlow("old", t0.Add(-6*time.Minute), 1)) // Floor is t0-5m
	h.poll()
	for i, c := range []int{1, 4} {
		h.clk.Advance(time.Minute)
		h.gw.Put(fakegw.NewFlow("old", t0.Add(-6*time.Minute), c+i))
		h.poll()
	}
	if evs := h.out.take(); len(evs) != 0 {
		t.Fatalf("events = %+v", evs)
	}
	if _, ok := h.p.st.Counts["old"]; ok {
		t.Error("record older than Floor was remembered")
	}
}

func TestSettleExcludesNewest(t *testing.T) {
	h := newHarness(t, "")
	h.put("fresh", 5*time.Second, 1)
	h.poll()
	if evs := h.out.take(); len(evs) != 0 {
		t.Fatalf("emitted inside settle: %+v", evs)
	}
	h.clk.Advance(20 * time.Second)
	h.poll()
	if evs := h.out.take(); len(evs) != 1 || evs[0].Flow.ID != "fresh" {
		t.Fatalf("events = %+v", evs)
	}
}

func TestEmitFailureChangesNothing(t *testing.T) {
	h := newHarness(t, "")
	h.put("a", 2*time.Minute, 3)
	h.put("b", 1*time.Minute, 2)
	before := fmt.Sprint(h.p.st)
	h.out.setFail(true)
	if _, err := h.p.PollOnce(context.Background()); err == nil {
		t.Fatal("expected an error")
	}
	if after := fmt.Sprint(h.p.st); after != before {
		t.Fatalf("state changed:\n%s\n%s", before, after)
	}
	h.out.setFail(false)
	h.poll()
	evs := h.out.take()
	if len(evs) != 2 || evs[0].CountDelta != 3 || evs[1].CountDelta != 2 || evs[0].Update || evs[1].Update {
		t.Fatalf("events = %+v", evs)
	}
}

// outage runs `steady` minutes of healthy one-minute polling, then `down`
// minutes of failing polls, and returns the harness before recovery.
func outage(t *testing.T, steady, down int, grow bool) (*harness, int) {
	t.Helper()
	h := newHarness(t, "")
	n := 0
	for m := 0; m < steady; m++ {
		h.clk.Advance(time.Minute)
		h.put(fmt.Sprintf("s%03d", m), 30*time.Second, 1)
		if grow && m == 39 { // time = start+38m, i.e. 22 minutes before the outage starts
			h.gw.Put(fakegw.NewFlow("grow", t0.Add(38*time.Minute), 1))
		}
		h.poll()
		n++
	}
	h.out.take()
	h.out.setFail(true)
	for m := 1; m <= down; m++ {
		h.clk.Advance(time.Minute)
		h.put(fmt.Sprintf("d%03d", m), 30*time.Second, 1)
		if grow && m == 5 {
			h.gw.Put(fakegw.NewFlow("grow", t0.Add(38*time.Minute), 4))
		}
		if _, err := h.p.PollOnce(context.Background()); err == nil {
			t.Fatal("expected an error during the outage")
		}
		n++
	}
	h.out.setFail(false)
	return h, down
}

func checkRecovery(t *testing.T, h *harness, down int) {
	t.Helper()
	h.clk.Advance(30 * time.Second)
	s := h.poll()
	if s.Truncated {
		t.Error("unexpected truncation")
	}
	if n := h.rec.droppedN("truncated"); n != 0 {
		t.Errorf("truncated = %d, want 0", n)
	}
	seen := map[string]int{}
	sum := map[string]int{}
	for _, e := range h.out.take() {
		seen[e.Flow.ID]++
		sum[e.Flow.ID] += e.CountDelta
	}
	for m := 1; m <= down; m++ {
		id := fmt.Sprintf("d%03d", m)
		if seen[id] != 1 {
			t.Errorf("%s emitted %d times, want 1", id, seen[id])
		}
	}
	h.clk.Advance(time.Minute)
	h.poll()
	if evs := h.out.take(); len(evs) != 0 {
		t.Fatalf("re-emitted: %+v", evs)
	}
}

func TestOutageWithinMaxLookbackLosesNothing(t *testing.T) {
	h, down := outage(t, 60, 40, true)
	// "grow" was delivered at count 1 before the outage and grew to 4 during it.
	h.clk.Advance(30 * time.Second)
	s := h.poll()
	if s.Truncated {
		t.Error("unexpected truncation")
	}
	sum := 0
	seen := map[string]int{}
	for _, e := range h.out.take() {
		seen[e.Flow.ID]++
		if e.Flow.ID == "grow" {
			sum += e.CountDelta
		}
	}
	if sum != 3 {
		t.Errorf("grow: deltas after the outage sum to %d, want 3 (1 before + 3 = 4)", sum)
	}
	for m := 1; m <= down; m++ {
		if id := fmt.Sprintf("d%03d", m); seen[id] != 1 {
			t.Errorf("%s emitted %d times, want 1", id, seen[id])
		}
	}
	if n := h.rec.droppedN("truncated"); n != 0 {
		t.Errorf("truncated = %d, want 0", n)
	}
}

func TestOutage59MinutesLosesNothing(t *testing.T) {
	h, down := outage(t, 0, 59, false)
	checkRecovery(t, h, down)
}

func TestOutageBeyondMaxLookbackTruncates(t *testing.T) {
	h := newHarness(t, "")
	h.out.setFail(true)
	for m := 0; m < 36; m++ { // 3h in 5 minute steps
		h.clk.Advance(5 * time.Minute)
		h.put(fmt.Sprintf("f%02d", m), time.Minute, 1)
		_, _ = h.p.PollOnce(context.Background())
	}
	if n := h.rec.droppedN("truncated"); n != 0 {
		t.Fatalf("truncation counted before delivery: %d", n)
	}
	h.out.setFail(false)
	s := h.poll()
	if !s.Truncated {
		t.Fatal("expected Truncated")
	}
	cut := h.clk.Now().Add(-time.Hour)
	evs := h.out.take()
	if len(evs) == 0 {
		t.Fatal("no events")
	}
	for _, e := range evs {
		if e.Flow.Time.Before(cut) {
			t.Errorf("%s at %s is older than max lookback", e.Flow.ID, e.Flow.Time)
		}
	}
	if len(evs) != 12 {
		t.Errorf("events = %d, want 12 (one hour of 5 minute steps)", len(evs))
	}
	if n := h.rec.droppedN("truncated"); n != 1 {
		t.Errorf("truncated = %d, want 1", n)
	}
	if n := len(h.p.st.Counts); n > 12 {
		t.Errorf("len(Counts) = %d, want <= 12", n)
	}
	h.clk.Advance(time.Minute)
	if s := h.poll(); s.Truncated {
		t.Error("truncated twice")
	}
	if n := h.rec.droppedN("truncated"); n != 1 {
		t.Errorf("truncated = %d after second poll, want 1", n)
	}
}

func TestSplitsWindowWhenCapped(t *testing.T) {
	h := newHarness(t, "")
	h.gw.SetCap(1000)
	const n = 2500
	for i := 0; i < n; i++ {
		h.gw.Put(fakegw.NewFlow(fmt.Sprintf("f%04d", i), t0.Add(-4*time.Minute+time.Duration(i)*80*time.Millisecond), 1))
	}
	h.poll()
	evs := h.out.take()
	seen := map[string]int{}
	for _, e := range evs {
		seen[e.Flow.ID]++
	}
	if len(evs) != n || len(seen) != n {
		t.Fatalf("events = %d, distinct = %d, want %d", len(evs), len(seen), n)
	}
}

func TestGatewayErrorReturnsErrorAndKeepsState(t *testing.T) {
	h := newHarness(t, "")
	h.put("a", 2*time.Minute, 2)
	h.poll()
	h.out.take()
	before := fmt.Sprint(h.p.st)
	h.clk.Advance(time.Minute)
	h.gw.FailNext(1, 500)
	if _, err := h.p.PollOnce(context.Background()); err == nil {
		t.Fatal("expected an error")
	}
	if after := fmt.Sprint(h.p.st); after != before {
		t.Fatalf("state changed:\n%s\n%s", before, after)
	}
	h.put("b", 30*time.Second, 1)
	h.poll()
	if evs := h.out.take(); len(evs) != 1 || evs[0].Flow.ID != "b" {
		t.Fatalf("events = %+v", evs)
	}
}

type slowSource struct {
	inflight, max, calls atomic.Int32
}

func (s *slowSource) Flows(ctx context.Context, _ string, _ unifi.Query) (unifi.Page, error) {
	n := s.inflight.Add(1)
	defer s.inflight.Add(-1)
	s.calls.Add(1)
	for {
		m := s.max.Load()
		if n <= m || s.max.CompareAndSwap(m, n) {
			break
		}
	}
	select {
	case <-time.After(25 * time.Millisecond):
	case <-ctx.Done():
	}
	return unifi.Page{}, nil
}

func TestRunDoesNotOverlap(t *testing.T) {
	src := &slowSource{}
	o := opts(&clock{t: t0}, "")
	o.Interval = 5 * time.Millisecond
	p, err := New(src, &recEmitter{}, nil, o)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- p.Run(ctx) }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Run = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after the context ended")
	}
	if src.calls.Load() < 2 {
		t.Errorf("only %d calls; Run did not poll repeatedly", src.calls.Load())
	}
	if m := src.max.Load(); m != 1 {
		t.Errorf("max in flight = %d, want 1", m)
	}
	if src.inflight.Load() != 0 {
		t.Error("call still in flight after Run returned")
	}
}

func TestNewRejectsMaxLookbackBelowWatch(t *testing.T) {
	o := opts(&clock{t: t0}, "")
	o.MaxLookback = 10 * time.Minute
	if _, err := New(&slowSource{}, &recEmitter{}, nil, o); err == nil {
		t.Fatal("expected an error")
	}
}

// stubSource returns canned pages.
type stubSource struct {
	mu    sync.Mutex
	calls int
	fn    func(call int, q unifi.Query) (unifi.Page, error)
}

func (s *stubSource) Flows(_ context.Context, _ string, q unifi.Query) (unifi.Page, error) {
	s.mu.Lock()
	s.calls++
	n := s.calls
	s.mu.Unlock()
	return s.fn(n, q)
}

func (s *stubSource) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func TestRecordOlderThanWindowIgnored(t *testing.T) {
	clk := &clock{t: t0}
	out := &recEmitter{}
	var stale atomic.Bool
	old := fakegw.NewFlow("stale", t0.Add(5*time.Minute), 1) // newer than Floor, older than from once the window has moved
	src := &stubSource{fn: func(int, unifi.Query) (unifi.Page, error) {
		if stale.Load() {
			return unifi.Page{Flows: []unifi.Flow{old}}, nil
		}
		return unifi.Page{}, nil
	}}
	p, err := New(src, out, nil, opts(clk, ""))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ { // move the window: from = LastTo - 30m passes Floor
		clk.Advance(10 * time.Minute)
		if _, err := p.PollOnce(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	stale.Store(true)
	for i := 0; i < 3; i++ {
		clk.Advance(time.Minute)
		if _, err := p.PollOnce(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if evs := out.take(); len(evs) != 0 {
		t.Fatalf("emitted a record older than the window: %+v", evs)
	}
	if p.Remembered() != 0 {
		t.Error("remembered a record older than the window")
	}
}

func TestRunawayPaginationStops(t *testing.T) {
	src := &stubSource{fn: func(n int, _ unifi.Query) (unifi.Page, error) {
		if n > 500 {
			return unifi.Page{}, errors.New("test stub: runaway")
		}
		return unifi.Page{HasNext: true}, nil
	}}
	h := &harness{clk: &clock{t: t0}, out: &recEmitter{}}
	p, err := New(src, h.out, nil, opts(h.clk, ""))
	if err != nil {
		t.Fatal(err)
	}
	before := fmt.Sprint(p.st)
	_, err = p.PollOnce(t.Context())
	if err == nil {
		t.Fatal("expected an error")
	}
	if n := src.callCount(); n > 10000/1000+2 {
		t.Errorf("%d pages requested, want at most %d", n, 10000/1000+2)
	}
	if after := fmt.Sprint(p.st); after != before {
		t.Errorf("state changed")
	}
}

func TestRunSurvivesPollErrors(t *testing.T) {
	flow := fakegw.NewFlow("a", t0.Add(-time.Minute), 2)
	src := &stubSource{fn: func(n int, _ unifi.Query) (unifi.Page, error) {
		if n <= 4 {
			return unifi.Page{}, &unifi.APIError{Status: 500}
		}
		return unifi.Page{Flows: []unifi.Flow{flow}}, nil
	}}
	out := &recEmitter{}
	o := opts(&clock{t: t0}, "")
	o.Interval = 5 * time.Millisecond
	p, err := New(src, out, nil, o)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- p.Run(ctx) }()
	deadline := time.After(5 * time.Second)
	for {
		out.mu.Lock()
		n := len(out.events)
		out.mu.Unlock()
		if n > 0 {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("Run stopped after a poll error: %v", err)
		case <-deadline:
			t.Fatal("no events delivered after the errors")
		case <-time.After(2 * time.Millisecond):
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("Run = %v", err)
	}
	if src.callCount() < 5 {
		t.Errorf("only %d calls", src.callCount())
	}
}

func TestSplitBoundaryLosesAndDuplicatesNothing(t *testing.T) {
	h := newHarness(t, "")
	h.gw.SetCap(4)
	// First poll: from = t0-5m, to = t0-15s; the midpoint is from + 142.5s.
	mid := t0.Add(-5 * time.Minute).Add(142500 * time.Millisecond)
	var want []string
	for i := -1; i <= 3; i++ {
		id := fmt.Sprintf("m%d", i+1)
		want = append(want, id)
		h.gw.Put(fakegw.NewFlow(id, mid.Add(time.Duration(i)*time.Millisecond), 1))
	}
	h.poll()
	seen := map[string]int{}
	for _, e := range h.out.take() {
		seen[e.Flow.ID]++
	}
	for _, id := range want {
		if seen[id] != 1 {
			t.Errorf("%s emitted %d times, want 1", id, seen[id])
		}
	}
}

func TestZeroCountTreatedAsOne(t *testing.T) {
	h := newHarness(t, "")
	h.gw.Put(fakegw.NewFlow("a", t0.Add(-2*time.Minute), 0))
	h.poll()
	evs := h.out.take()
	if len(evs) != 1 || evs[0].CountDelta != 1 || evs[0].Update {
		t.Fatalf("events = %+v", evs)
	}
	h.clk.Advance(time.Minute)
	h.poll()
	if evs := h.out.take(); len(evs) != 0 {
		t.Fatalf("re-emitted: %+v", evs)
	}
	h.clk.Advance(time.Minute)
	h.gw.Put(fakegw.NewFlow("a", t0.Add(-2*time.Minute), 3))
	h.poll()
	evs = h.out.take()
	if len(evs) != 1 || evs[0].CountDelta != 2 || !evs[0].Update {
		t.Fatalf("events = %+v", evs)
	}
}

func TestMemoryStaysBounded(t *testing.T) {
	sp := statePath(t)
	h := newHarness(t, sp)
	var size2h int64
	maxRemembered := 0
	for m := 0; m < 180; m++ {
		h.clk.Advance(time.Minute)
		h.put(fmt.Sprintf("f%03d", m), 30*time.Second, 1)
		h.poll()
		maxRemembered = max(maxRemembered, h.p.Remembered())
		if m == 119 {
			fi, err := os.Stat(sp)
			if err != nil {
				t.Fatal(err)
			}
			size2h = fi.Size()
		}
	}
	h.out.take()
	bound := int((30*time.Minute+time.Minute+15*time.Second)/time.Minute) + 3
	if maxRemembered > bound {
		t.Errorf("remembered up to %d records, want <= %d", maxRemembered, bound)
	}
	fi, err := os.Stat(sp)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Size() > size2h+size2h/10 {
		t.Errorf("state file grew from %d (2h) to %d bytes (3h)", size2h, fi.Size())
	}
}

// A gateway that always answers or_more must not make one poll send thousands
// of requests: the poll has a budget of 200 and fails when it is spent.
func TestOrMoreAlwaysIsBoundedAndFails(t *testing.T) {
	src := &stubSource{fn: func(int, unifi.Query) (unifi.Page, error) {
		return unifi.Page{OrMore: true}, nil
	}}
	h := &harness{clk: &clock{t: t0}, out: &recEmitter{}}
	p, err := New(src, h.out, nil, opts(h.clk, ""))
	if err != nil {
		t.Fatal(err)
	}
	before := fmt.Sprint(p.st)
	_, err = p.PollOnce(t.Context())
	if err == nil {
		t.Fatal("expected an error")
	}
	if n, max := src.callCount(), 200+4*10; n > max {
		t.Errorf("%d requests in one poll, want at most %d", n, max)
	}
	if after := fmt.Sprint(p.st); after != before {
		t.Errorf("state changed: %s -> %s", before, after)
	}
}

// A legitimate large window still succeeds within the budget; it also needs the
// page loop to cross more than one page.
func TestLargeWindowWithinBudget(t *testing.T) {
	h := newHarness(t, "")
	h.gw.SetCap(10000)
	const n = 12500
	for i := 0; i < n; i++ {
		h.gw.Put(fakegw.NewFlow(fmt.Sprintf("f%05d", i), t0.Add(-4*time.Minute+time.Duration(i)*17*time.Millisecond), 1))
	}
	h.poll()
	seen := map[string]int{}
	for _, e := range h.out.take() {
		seen[e.Flow.ID]++
	}
	if len(seen) != n {
		t.Fatalf("delivered %d distinct records, want %d", len(seen), n)
	}
	for id, c := range seen {
		if c != 1 {
			t.Fatalf("%s delivered %d times", id, c)
		}
	}
	if reqs := len(h.gw.Requests()); reqs > 240 {
		t.Errorf("%d requests, want at most 240", reqs)
	}
}

// If the gateway moves a record's time forward as its count grows, the entry
// keeps the later time, so it is not pruned and re-emitted while still in the window.
func TestMovedTimeKeepsLaterTime(t *testing.T) {
	h := newHarness(t, "")
	h.gw.Put(fakegw.NewFlow("a", t0.Add(-2*time.Minute), 2))
	h.poll()
	total := 0
	for _, e := range h.out.take() {
		total += e.CountDelta
	}
	h.clk.Advance(28 * time.Minute)
	moved := fakegw.NewFlow("a", h.clk.Now().Add(-time.Minute), 5)
	for i := 0; i < 30; i++ {
		h.gw.Put(moved)
		h.poll()
		for _, e := range h.out.take() {
			total += e.CountDelta
		}
		h.clk.Advance(time.Minute)
	}
	if total != 5 {
		t.Fatalf("sum of count_delta = %d, want 5 (no re-emission)", total)
	}
}

// The request budget grows with 1/page size: a small page size on a large
// window needs many pages and must still succeed.
func TestSmallPageSizeLargeWindowWithinBudget(t *testing.T) {
	for _, c := range []struct{ pageSize, n int }{{50, 10001}, {100, 20000}} {
		h := newHarness(t, "")
		h.gw.SetCap(10000)
		o := opts(h.clk, "")
		o.PageSize = c.pageSize
		p, err := New(h.cl, h.out, h.rec, o)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < c.n; i++ {
			h.gw.Put(fakegw.NewFlow(fmt.Sprintf("f%05d", i), t0.Add(-4*time.Minute+time.Duration(i)*10*time.Millisecond), 1))
		}
		if _, err := p.PollOnce(t.Context()); err != nil {
			t.Fatalf("page size %d, %d records: %v", c.pageSize, c.n, err)
		}
		if got := len(h.out.take()); got != c.n {
			t.Fatalf("page size %d: delivered %d, want %d", c.pageSize, got, c.n)
		}
	}
}

// A count decrease must keep the later time too, or the entry is pruned while
// the record is still in the window and then re-emitted as new.
func TestDecreaseWithMovedTimeKeepsLaterTime(t *testing.T) {
	h := newHarness(t, "")
	h.gw.Put(fakegw.NewFlow("a", t0.Add(-2*time.Minute), 5))
	h.poll()
	total := 0
	for _, e := range h.out.take() {
		total += e.CountDelta
	}
	h.clk.Advance(28 * time.Minute)
	moved := fakegw.NewFlow("a", h.clk.Now().Add(-time.Minute), 3)
	for i := 0; i < 30; i++ {
		h.gw.Put(moved)
		h.poll()
		for _, e := range h.out.take() {
			total += e.CountDelta
		}
		h.clk.Advance(time.Minute)
	}
	if total != 5 {
		t.Fatalf("sum of count_delta = %d, want 5 (no re-emission)", total)
	}
}

// runUntilEmit starts Run with the given grace over a gated emitter and waits
// until the first poll is inside Emit.
func runUntilEmit(t *testing.T, h *harness, state string, grace time.Duration) (*gateEmitter, context.CancelFunc, chan error) {
	t.Helper()
	gate := newGateEmitter()
	o := opts(h.clk, state)
	o.ShutdownGrace = grace
	p, err := New(h.cl, gate, h.rec, o)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done := make(chan error, 1)
	go func() { done <- p.Run(ctx) }()
	select {
	case <-gate.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the poll never reached Emit")
	}
	return gate, cancel, done
}

func waitRun(t *testing.T, done chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return")
		return nil
	}
}

// Shutdown between Emit and the state save: the running poll finishes within
// the grace period and saves its state, so a restart sends nothing twice (#6).
func TestShutdownLetsTheRunningPollFinish(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state.json")
	h := newHarness(t, state)
	h.put("a", 2*time.Minute, 3)
	gate, cancel, done := runUntilEmit(t, h, state, 10*time.Second)
	cancel() // the shutdown signal arrives while the batch is being written
	close(gate.release)
	if err := waitRun(t, done); err != nil {
		t.Fatalf("Run = %v, want nil: the poll finished within the grace period", err)
	}
	if evs := gate.take(); len(evs) != 1 {
		t.Fatalf("delivered %d events, want 1", len(evs))
	}
	if n := h.rec.pollErrN(); n != 0 {
		t.Errorf("poll errors = %d, want 0", n)
	}
	h.restart(state)
	h.poll()
	if evs := h.out.take(); len(evs) != 0 {
		t.Fatalf("after the restart %d events were sent again, want 0: %+v", len(evs), evs)
	}
}

// A poll still running when the grace period ends is cancelled. That is not a
// poll error, and since nothing was saved the batch is sent after the restart:
// delivery stays at least once (#6).
func TestShutdownCancelsAPollThatOutlivesTheGrace(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state.json")
	h := newHarness(t, state)
	h.put("a", 2*time.Minute, 3)
	_, cancel, done := runUntilEmit(t, h, state, 20*time.Millisecond)
	cancel() // the gate is never released
	if err := waitRun(t, done); !errors.Is(err, ErrPollCancelled) {
		t.Fatalf("Run = %v, want ErrPollCancelled", err)
	}
	if n := h.rec.pollErrN(); n != 0 {
		t.Errorf("poll errors = %d, want 0: cancellation by shutdown is not a poll error", n)
	}
	h.restart(state)
	h.poll()
	if evs := h.out.take(); len(evs) != 1 {
		t.Fatalf("after the restart %d events were sent, want 1 (the abandoned batch)", len(evs))
	}
}

// A window that is already at the one-second minimum and still has more
// records than the gateway lists is used as is, and the loss is counted once
// per poll, however many such windows the poll met (#5).
func TestCappedOneSecondWindowIsCounted(t *testing.T) {
	h := newHarness(t, "")
	h.gw.SetCap(2)
	for _, at := range []time.Duration{4 * time.Minute, 2 * time.Minute} {
		for i := 0; i < 3; i++ {
			h.gw.Put(fakegw.NewFlow(fmt.Sprintf("c%d-%d", at/time.Minute, i), t0.Add(-at), 1))
		}
	}
	h.poll()
	if n := len(h.out.take()); n != 4 {
		t.Errorf("events = %d, want 4 (two of each crowded millisecond)", n)
	}
	if n := h.rec.droppedN("capped"); n != 1 {
		t.Errorf("capped = %d after one poll, want 1", n)
	}
	h.clk.Advance(time.Minute)
	h.poll()
	if n := h.rec.droppedN("capped"); n != 2 {
		t.Errorf("capped = %d after two polls, want 2", n)
	}
}

// A window that fits is not counted as capped.
func TestUncappedWindowIsNotCounted(t *testing.T) {
	h := newHarness(t, "")
	h.put("a", 2*time.Minute, 1)
	h.poll()
	if n := h.rec.droppedN("capped"); n != 0 {
		t.Errorf("capped = %d, want 0", n)
	}
}

// Records without an id cannot be told apart, so each poll that reads one
// counts it (#5).
func TestNoIDCountedOnEachPollThatReadsIt(t *testing.T) {
	src := &stubSource{fn: func(int, unifi.Query) (unifi.Page, error) {
		return unifi.Page{Skipped: 2}, nil
	}}
	clk := &clock{t: t0}
	rec := &recRecorder{}
	p, err := New(src, &recEmitter{}, rec, opts(clk, ""))
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 2; i++ {
		if _, err := p.PollOnce(t.Context()); err != nil {
			t.Fatal(err)
		}
		if n := rec.droppedN("no_id"); n != 2*i {
			t.Errorf("no_id = %d after poll %d, want %d", n, i, 2*i)
		}
		clk.Advance(time.Minute)
	}
}
