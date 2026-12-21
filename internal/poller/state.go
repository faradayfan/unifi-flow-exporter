package poller

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const stateVersion = 1

// entry is what is remembered about one record.
type entry struct {
	Count int       `json:"count"`
	Time  time.Time `json:"time"`
}

// state is the poller's memory. It is also the state file's JSON shape.
type state struct {
	Version int              `json:"version"`
	Floor   time.Time        `json:"floor"`
	LastTo  time.Time        `json:"last_to"`
	Counts  map[string]entry `json:"counts"`
}

// loadState reads the state file. found is false when the file does not exist;
// err is non-nil when it exists but cannot be used.
func loadState(path string) (st state, found bool, err error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return state{}, false, nil
	}
	if err != nil {
		return state{}, true, err
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return state{}, true, err
	}
	if st.Version != stateVersion {
		return state{}, true, fmt.Errorf("unsupported state version %d", st.Version)
	}
	if st.Floor.IsZero() || st.LastTo.IsZero() {
		return state{}, true, errors.New("state file lacks floor or last_to")
	}
	if st.Counts == nil {
		st.Counts = map[string]entry{}
	}
	return st, true, nil
}

// tempPattern names saveState's temporary files.
const tempPattern = ".state-*.tmp"

// removeStaleTemps deletes temporary files that saveState left in the state
// file's directory when the process stopped between writing and renaming. Only
// one exporter uses a state directory, so none of them is in use. Failures are
// ignored: a leftover file is harmless.
func removeStaleTemps(path string) {
	matches, _ := filepath.Glob(filepath.Join(filepath.Dir(path), tempPattern))
	for _, m := range matches {
		_ = os.Remove(m)
	}
}

// saveState writes the state atomically: temp file in the same directory,
// fsync, rename. The file has mode 0600.
func saveState(path string, st state) (err error) {
	st.Version = stateVersion
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, tempPattern)
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if err = f.Chmod(0o600); err != nil {
		return err
	}
	if _, err = f.Write(raw); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	if d, derr := os.Open(dir); derr == nil { // best effort: persist the rename
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
