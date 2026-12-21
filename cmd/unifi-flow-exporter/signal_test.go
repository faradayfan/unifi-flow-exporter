//go:build unix

package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"testing"
	"time"
)

// TestSecondSignalExitsImmediately runs the real main in a child process (this
// test binary, re-run with signalHelperEnv set). A poll is in progress, because
// the gateway never answers the flow request. The first SIGTERM starts the grace
// period, so the process stays up; a second one ends it at once (#6).
func TestSecondSignalExitsImmediately(t *testing.T) {
	if os.Getenv(signalHelperEnv) == "1" {
		os.Args = os.Args[:1] // the options come from the environment
		main()
		return
	}
	polling, unblock := make(chan struct{}), make(chan struct{})
	var once sync.Once
	gw := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/auth/login":
			w.Header().Set("X-Csrf-Token", "token")
		case "/api/auth/logout":
		default: // the flow request is never answered
			once.Do(func() { close(polling) })
			select {
			case <-r.Context().Done():
			case <-unblock:
			}
		}
	}))
	t.Cleanup(gw.Close)
	t.Cleanup(func() { close(unblock) }) // runs before gw.Close

	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestSecondSignalExitsImmediately$")
	cmd.Env = append(os.Environ(), signalHelperEnv+"=1",
		"UFE_UNIFI_URL="+gw.URL, "UFE_UNIFI_INSECURE_SKIP_VERIFY=true",
		"UFE_UNIFI_USERNAME=example-user", "UFE_UNIFI_PASSWORD=example-pass",
		"UFE_LISTEN=127.0.0.1:0", "UFE_POLL_INTERVAL=1m")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })

	select {
	case <-polling:
	case err := <-exited:
		t.Fatalf("the child exited before polling: %v", err)
	case <-time.After(waitMax):
		t.Fatal("the child never polled")
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-exited:
		t.Fatalf("the child exited on the first signal (%v), want it to wait for the running poll", err)
	case <-time.After(500 * time.Millisecond):
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-exited:
		if err == nil {
			t.Error("the child exited cleanly; want it ended by the second signal")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the child did not exit on the second signal")
	}
}

const signalHelperEnv = "UFE_TEST_SIGNAL_HELPER"
