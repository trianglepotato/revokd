package controlplane

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/trianglepotato/revokd/internal/control"
)

func TestWALReplayRebuildsStateAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wal.log")

	p1, err := New(Config{WALPath: path})
	if err != nil {
		t.Fatal(err)
	}
	p1.revoke("s1", "soc-manual", time.Now())
	if err := p1.wal.Close(); err != nil {
		t.Fatal(err)
	}

	// Simulate a restart: a fresh Plane pointed at the same WAL path must
	// recover the revoked state without any gateway resending anything.
	p2, err := New(Config{WALPath: path})
	if err != nil {
		t.Fatal(err)
	}
	if !p2.store.Revoked("s1") {
		t.Fatal("restarted plane should recover revoked state from the WAL")
	}
	if got, want := p2.store.Epoch("s1"), p1.store.Epoch("s1"); got != want {
		t.Fatalf("epoch mismatch: got %d, want %d", got, want)
	}
}

func TestWALMissingFileIsEmptyLog(t *testing.T) {
	events, err := replayWAL(filepath.Join(t.TempDir(), "does-not-exist.log"))
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 0 {
		t.Fatalf("got %d events, want 0", len(events))
	}
}

func TestWALReplayIgnoresStaleDuplicateEpoch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wal.log")
	w, err := openWAL(path)
	if err != nil {
		t.Fatal(err)
	}
	// A revoke at epoch 2 followed by a lower/equal-epoch entry (e.g. a
	// retried append) must not undo the newer decision on replay.
	if err := w.append(control.Event{ID: "e1", SessionID: "s1", Epoch: 2, Action: control.ActionRevoke}); err != nil {
		t.Fatal(err)
	}
	if err := w.append(control.Event{ID: "e2", SessionID: "s1", Epoch: 1, Action: control.ActionRestore}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	p, err := New(Config{WALPath: path})
	if err != nil {
		t.Fatal(err)
	}
	if !p.store.Revoked("s1") {
		t.Fatal("replay must keep the higher-epoch revoke, not the stale restore")
	}
}
