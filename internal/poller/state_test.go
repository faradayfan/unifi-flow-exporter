package poller

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/faradayfan/unifi-flow-exporter/internal/fakegw"
)

func statePath(t *testing.T) string { return filepath.Join(t.TempDir(), "state.json") }

func TestStateRoundTrip(t *testing.T) {
	sp := statePath(t)
	h := newHarness(t, sp)
	h.put("a", 2*time.Minute, 3)
	h.put("b", 1*time.Minute, 1)
	h.poll()
	if evs := h.out.take(); len(evs) != 2 {
		t.Fatalf("first process emitted %d", len(evs))
	}
	h.restart(sp)
	h.clk.Advance(time.Minute)
	h.poll()
	if evs := h.out.take(); len(evs) != 0 {
		t.Fatalf("second process re-emitted %+v", evs)
	}
}

func TestRestartWithStateCarriesDeltas(t *testing.T) {
	sp := statePath(t)
	h := newHarness(t, sp)
	h.gw.Put(fakegw.NewFlow("a", t0.Add(-2*time.Minute), 4))
	h.poll()
	h.out.take()
	h.restart(sp)
	h.clk.Advance(time.Minute)
	h.gw.Put(fakegw.NewFlow("a", t0.Add(-2*time.Minute), 7))
	h.poll()
	evs := h.out.take()
	if len(evs) != 1 || evs[0].CountDelta != 3 || !evs[0].Update {
		t.Fatalf("events = %+v", evs)
	}
}

func TestMissingStateStartsFresh(t *testing.T) {
	h := newHarness(t, statePath(t))
	if h.rec.stateErrN("corrupt") != 0 {
		t.Error("missing file reported as corrupt")
	}
	h.put("a", 2*time.Minute, 2)
	h.poll()
	if evs := h.out.take(); len(evs) != 1 {
		t.Fatalf("events = %+v", evs)
	}
}

func TestCorruptStateStartsFreshAndReports(t *testing.T) {
	sp := statePath(t)
	if err := os.WriteFile(sp, []byte("{not json at all"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, sp) // fatal if New errors
	if n := h.rec.stateErrN("corrupt"); n != 1 {
		t.Fatalf("StateError(corrupt) = %d, want 1", n)
	}
	h.put("a", 2*time.Minute, 2)
	h.poll()
	if evs := h.out.take(); len(evs) != 1 {
		t.Fatalf("events = %+v", evs)
	}
	// The next start reads the rewritten file cleanly.
	h.restart(sp)
	if n := h.rec.stateErrN("corrupt"); n != 1 {
		t.Errorf("StateError(corrupt) = %d after restart, want still 1", n)
	}
}

func TestUnwritableStateStillDelivers(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	h := newHarness(t, filepath.Join(dir, "state.json"))
	h.put("a", 2*time.Minute, 2)
	if _, err := h.p.PollOnce(t.Context()); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	if evs := h.out.take(); len(evs) != 1 {
		t.Fatalf("events = %+v", evs)
	}
	if h.rec.stateErrN("write") == 0 {
		t.Error("StateError(write) not reported")
	}
}

func TestStateFileMode0600(t *testing.T) {
	sp := statePath(t)
	h := newHarness(t, sp)
	h.put("a", 2*time.Minute, 2)
	h.poll()
	fi, err := os.Stat(sp)
	if err != nil {
		t.Fatal(err)
	}
	if m := fi.Mode().Perm(); m != 0o600 {
		t.Errorf("mode = %o, want 600", m)
	}
	raw, _ := os.ReadFile(sp)
	var v struct{ Version int }
	if err := json.Unmarshal(raw, &v); err != nil || v.Version != 1 {
		t.Errorf("version = %d err = %v", v.Version, err)
	}
	entries, _ := os.ReadDir(filepath.Dir(sp))
	if len(entries) != 1 {
		t.Errorf("leftover files in state dir: %v", entries)
	}
}

// Leftover temporary files from a crash between writing and renaming the
// state are removed on start; other files in the directory are kept (#17).
func TestStaleStateTempFilesRemovedOnStart(t *testing.T) {
	dir := t.TempDir()
	stale := []string{".state-123.tmp", ".state-abc.tmp"}
	kept := []string{"other.tmp", "state-1.tmp", ".state-1.json", "notes.txt"}
	for _, n := range append(append([]string{}, stale...), kept...) {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	newHarness(t, filepath.Join(dir, "state.json"))
	for _, n := range stale {
		if _, err := os.Stat(filepath.Join(dir, n)); !os.IsNotExist(err) {
			t.Errorf("%s still there (err %v)", n, err)
		}
	}
	for _, n := range kept {
		if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
			t.Errorf("%s removed: %v", n, err)
		}
	}
}

// What the README says about the exporter's clock moving backwards (#17): a
// jump back re-sends records from the part of the window that was already
// left, at most one --watch window of them, and loses nothing once the clock
// is right again. Putting right a jump of more than --max-lookback counts as
// one truncation.
func TestClockMovingBackwards(t *testing.T) {
	for _, c := range []struct {
		back      time.Duration
		maxSent   int
		truncated int
	}{{10 * time.Minute, 10, 0}, {2 * time.Hour, 30, 1}} {
		h := newHarness(t, "")
		seen := map[string]int{}
		take := func() int {
			evs := h.out.take()
			for _, e := range evs {
				seen[e.Flow.ID]++
			}
			return len(evs)
		}
		// One record a minute for an hour, polled every minute.
		for i := 0; i < 60; i++ {
			h.put(fmt.Sprintf("r%02d", i), 30*time.Second, 1)
			h.poll()
			take()
			h.clk.Advance(time.Minute)
		}
		h.clk.Advance(-c.back)
		h.poll()
		resent := take()
		if resent > c.maxSent {
			t.Errorf("back %s: %d records sent again, want at most %d", c.back, resent, c.maxSent)
		}
		// The clock is put right; new records keep coming.
		h.clk.Advance(c.back)
		for i := 60; i < 65; i++ {
			h.put(fmt.Sprintf("r%02d", i), 30*time.Second, 1)
			h.poll()
			take()
			h.clk.Advance(time.Minute)
		}
		for i := 0; i < 65; i++ {
			if seen[fmt.Sprintf("r%02d", i)] == 0 {
				t.Errorf("back %s: r%02d never sent", c.back, i)
			}
		}
		if n := h.rec.droppedN("truncated"); n != c.truncated {
			t.Errorf("back %s: truncated = %d, want %d", c.back, n, c.truncated)
		}
	}
}
