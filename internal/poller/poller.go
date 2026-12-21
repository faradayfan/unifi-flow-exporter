// Package poller reads a sliding window of gateway flows and emits an event
// for each new record and each growth of a record's count.
package poller

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/faradayfan/unifi-flow-exporter/internal/unifi"
)

// Source returns one page of flows.
type Source interface {
	Flows(ctx context.Context, site string, q unifi.Query) (unifi.Page, error)
}

// Event is one new record or one count increase.
type Event struct {
	Site       string
	Flow       unifi.Flow
	CountDelta int  // > 0 always
	Update     bool // false on first sight
}

// Emitter delivers events. A nil error means every event was delivered.
type Emitter interface {
	Emit(ctx context.Context, evs []Event) error
}

// Recorder receives operational signals (implemented by metrics).
type Recorder interface {
	PollDone(d time.Duration, err error)
	Dropped(reason string, n int) // "truncated", "capped", "no_id", "count_decreased"
	StateError(kind string)       // "corrupt", "write"
	NewestRecord(t time.Time)
}

// NopRecorder is a Recorder that does nothing.
type NopRecorder struct{}

func (NopRecorder) PollDone(time.Duration, error) {}
func (NopRecorder) Dropped(string, int)           {}
func (NopRecorder) StateError(string)             {}
func (NopRecorder) NewestRecord(time.Time)        {}

// Options configure a Poller.
type Options struct {
	Site                                                  string
	Interval, Settle, Watch, InitialLookback, MaxLookback time.Duration
	PageSize                                              int
	Actions, Risks, Directions, PolicyTypes               []string
	StatePath                                             string // "" = memory only
	Now                                                   func() time.Time
	// ShutdownGrace is how long Run lets a poll that is running when ctx is
	// done go on before cancelling it, so that a batch being written can
	// finish and its state be saved. 0 cancels it at once.
	ShutdownGrace time.Duration
}

// ErrPollCancelled is returned by Run when the poll that was running at
// shutdown did not finish within Options.ShutdownGrace and was cancelled. Its
// batch was not recorded as delivered, so it is sent again after a restart.
var ErrPollCancelled = errors.New("poller: the running poll was cancelled at shutdown")

// Stats describes one poll.
type Stats struct {
	Read, New, Updated, Emitted int
	From, To                    time.Time
	Truncated                   bool
}

const (
	defaultPageSize = 1000
	minSplit        = time.Second
	maxTotal        = 10000 // the gateway's cap on a listing
	// A poll may send 200 gateway requests plus four times the pages a full
	// listing needs at the page size (pages and window splits together).
	baseRequests = 200
)

// Poller polls a Source and emits events.
type Poller struct {
	src Source
	out Emitter
	rec Recorder
	opt Options

	mu sync.Mutex // serialises PollOnce
	st state

	newTicker func(d time.Duration) (<-chan time.Time, func()) // replaced in tests
}

// New validates the options and loads the state file, if any. A missing or
// corrupt state file starts fresh; a corrupt one is reported to rec. Temporary
// files left by a crash while saving the state are removed first.
func New(src Source, out Emitter, rec Recorder, opt Options) (*Poller, error) {
	if opt.MaxLookback < opt.Watch {
		return nil, fmt.Errorf("poller: max lookback (%s) must be at least watch (%s)", opt.MaxLookback, opt.Watch)
	}
	if src == nil || out == nil {
		return nil, errors.New("poller: source and emitter are required")
	}
	if rec == nil {
		rec = NopRecorder{}
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.PageSize <= 0 {
		opt.PageSize = defaultPageSize
	}
	p := &Poller{src: src, out: out, rec: rec, opt: opt, newTicker: func(d time.Duration) (<-chan time.Time, func()) {
		t := time.NewTicker(d)
		return t.C, t.Stop
	}}
	if opt.StatePath != "" {
		removeStaleTemps(opt.StatePath)
		st, found, err := loadState(opt.StatePath)
		switch {
		case err != nil:
			rec.StateError("corrupt")
		case found:
			p.st = st
		}
	}
	if p.st.Counts == nil {
		now := opt.Now().UTC()
		p.st = state{Version: stateVersion, Floor: now.Add(-opt.InitialLookback), LastTo: now, Counts: map[string]entry{}}
	}
	return p, nil
}

// Run calls PollOnce every Interval until ctx is done, starting immediately.
// Polls never overlap. A failed poll is reported to the Recorder and does not
// stop Run. When ctx is done no new poll starts; a running one may go on for
// Options.ShutdownGrace before it is cancelled. Run returns nil, or
// ErrPollCancelled if it had to cancel a poll. A poll cancelled that way is not
// reported to the Recorder as failed: it is a shutdown, not an outage.
func (p *Poller) Run(ctx context.Context) error {
	if p.opt.Interval <= 0 {
		return errors.New("poller: interval must be positive")
	}
	ticks, stop := p.newTicker(p.opt.Interval)
	defer stop()
	// Polls get their own context, cancelled only when the grace period after
	// ctx is done has passed.
	pollCtx, cancelPoll := context.WithCancel(context.WithoutCancel(ctx))
	defer cancelPoll()
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		select {
		case <-ctx.Done():
		case <-finished:
			return
		}
		grace := time.NewTimer(p.opt.ShutdownGrace)
		defer grace.Stop()
		select {
		case <-grace.C:
			cancelPoll()
		case <-finished:
		}
	}()
	for {
		if _, err := p.pollOnce(pollCtx, true); err != nil && pollCtx.Err() != nil {
			return ErrPollCancelled
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticks:
		}
		if ctx.Err() != nil {
			return nil
		}
	}
}

type update struct {
	id string
	e  entry
}

// PollOnce performs one poll. On any error the state is unchanged.
func (p *Poller) PollOnce(ctx context.Context) (Stats, error) {
	return p.pollOnce(ctx, false)
}

// pollOnce is PollOnce; with shutdown set, a poll that fails because ctx was
// cancelled is not reported to the Recorder.
func (p *Poller) pollOnce(ctx context.Context, shutdown bool) (Stats, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	start := p.opt.Now()
	stats, err := p.poll(ctx)
	if err != nil && shutdown && ctx.Err() != nil {
		return stats, err
	}
	p.rec.PollDone(p.opt.Now().Sub(start), err)
	return stats, err
}

// requestBudget is the most gateway requests one poll may send.
func (p *Poller) requestBudget() int {
	return baseRequests + 4*((maxTotal+p.opt.PageSize-1)/p.opt.PageSize)
}

func (p *Poller) poll(ctx context.Context) (Stats, error) {
	now := p.opt.Now().UTC()
	floor := p.st.Floor
	to := now.Add(-p.opt.Settle)
	var from time.Time
	stats := Stats{To: to}
	if now.Sub(p.st.LastTo) > p.opt.MaxLookback {
		// Nothing was delivered for longer than the maximum: start over from
		// now - MaxLookback.
		from = now.Add(-p.opt.MaxLookback)
		floor = from
		stats.Truncated = true
	} else {
		from = maxTime(floor, minTime(now, p.st.LastTo).Add(-p.opt.Watch))
	}
	stats.From = from

	flows := map[string]unifi.Flow{}
	var fs fetchState
	if !to.Before(from) {
		if err := p.fetch(ctx, from, to, flows, &fs); err != nil {
			return stats, err
		}
	}
	stats.Read = len(flows)

	var evs []Event
	var updates []update
	decreased := 0
	var newest time.Time
	for _, f := range flows {
		if f.Time.Before(from) {
			continue
		}
		if f.Time.After(newest) {
			newest = f.Time
		}
		count := max(f.Count, 1)
		prev, known := p.st.Counts[f.ID]
		switch {
		case !known:
			evs = append(evs, Event{Site: p.opt.Site, Flow: f, CountDelta: count})
			updates = append(updates, update{f.ID, entry{count, f.Time}})
			stats.New++
		case count > prev.Count:
			evs = append(evs, Event{Site: p.opt.Site, Flow: f, CountDelta: count - prev.Count, Update: true})
			updates = append(updates, update{f.ID, entry{count, maxTime(prev.Time, f.Time)}})
			stats.Updated++
		case count < prev.Count:
			updates = append(updates, update{f.ID, entry{count, maxTime(prev.Time, f.Time)}})
			decreased++
		}
	}
	sort.Slice(evs, func(i, j int) bool {
		a, b := evs[i].Flow, evs[j].Flow
		if !a.Time.Equal(b.Time) {
			return a.Time.Before(b.Time)
		}
		return a.ID < b.ID
	})

	if len(evs) > 0 {
		if err := p.out.Emit(ctx, evs); err != nil {
			stats.New, stats.Updated = 0, 0
			return stats, fmt.Errorf("poller: emitting events: %w", err)
		}
	}
	stats.Emitted = len(evs)

	// Delivered: commit.
	if stats.Truncated {
		p.st.Floor = floor
		p.rec.Dropped("truncated", 1)
	}
	if fs.capped {
		p.rec.Dropped("capped", 1)
	}
	if fs.skipped > 0 {
		// Records without an id cannot be told apart, so one is counted on
		// every poll that reads it.
		p.rec.Dropped("no_id", fs.skipped)
	}
	if decreased > 0 {
		p.rec.Dropped("count_decreased", decreased)
	}
	for _, u := range updates {
		p.st.Counts[u.id] = u.e
	}
	p.st.LastTo = to
	for id, e := range p.st.Counts {
		if e.Time.Before(from) {
			delete(p.st.Counts, id)
		}
	}
	if !newest.IsZero() {
		p.rec.NewestRecord(newest)
	}
	if p.opt.StatePath != "" {
		if err := saveState(p.opt.StatePath, p.st); err != nil {
			p.rec.StateError("write")
		}
	}
	return stats, nil
}

// fetchState is what fetch reports about one poll's requests.
type fetchState struct {
	skipped  int  // records without an id or a time
	requests int  // gateway requests sent
	capped   bool // a window under one second still had more records than listed
}

// fetch reads every page for [from, to] into out (keeping the highest count per
// id). When the gateway reports more records than it will list, the window is
// split at its midpoint, down to one second; a shorter window is read as listed
// and marked capped.
func (p *Poller) fetch(ctx context.Context, from, to time.Time, out map[string]unifi.Flow, fs *fetchState) error {
	var got []unifi.Flow
	skip := 0
	maxPages := maxTotal/p.opt.PageSize + 2
	for pn := 0; ; pn++ {
		if budget := p.requestBudget(); fs.requests >= budget {
			return fmt.Errorf("poller: this poll needed more than %d gateway requests and was stopped, nothing was delivered: either the gateway keeps reporting more records than it lists, or --page-size (%d) is too small for the volume", budget, p.opt.PageSize)
		}
		fs.requests++
		page, err := p.src.Flows(ctx, p.opt.Site, unifi.Query{
			From: from, To: to, PageNumber: pn, PageSize: p.opt.PageSize,
			Actions: p.opt.Actions, Risks: p.opt.Risks, Directions: p.opt.Directions, PolicyTypes: p.opt.PolicyTypes,
		})
		if err != nil {
			return err
		}
		if page.OrMore {
			if to.Sub(from) >= minSplit {
				mid := from.Add(to.Sub(from) / 2).Truncate(time.Millisecond)
				if err := p.fetch(ctx, from, mid, out, fs); err != nil {
					return err
				}
				return p.fetch(ctx, mid.Add(time.Millisecond), to, out, fs)
			}
			fs.capped = true
		}
		skip += page.Skipped
		got = append(got, page.Flows...)
		if !page.HasNext {
			break
		}
		if pn+1 >= maxPages {
			return fmt.Errorf("poller: gateway still reports more pages after %d pages of %d", maxPages, p.opt.PageSize)
		}
	}
	fs.skipped += skip
	for _, f := range got {
		if old, ok := out[f.ID]; !ok || f.Count > old.Count {
			out[f.ID] = f
		}
	}
	return nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
