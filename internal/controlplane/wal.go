package controlplane

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"sync"

	"github.com/trianglepotato/revokd/internal/control"
)

// wal is an append-only, fsync'd log of every revoke/restore decision the
// control plane makes. A primary appends an Event before telling any
// gateway about it; replaying the file on startup rebuilds epochs/revoked
// exactly as they were, which is what lets a restarted primary (or a
// standby promoted after one dies) recover state without asking anyone
// else.
type wal struct {
	mu sync.Mutex
	f  *os.File
}

func openWAL(path string) (*wal, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	return &wal{f: f}, nil
}

// append durably records ev before returning, so a crash right after
// append() cannot lose a decision the caller is about to act on.
func (w *wal) append(ev control.Event) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if _, err := w.f.Write(b); err != nil {
		return err
	}
	return w.f.Sync()
}

func (w *wal) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.f.Close()
}

// replayWAL reads every event previously appended to path, in order. A
// missing file means an empty log, not an error.
func replayWAL(path string) ([]control.Event, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []control.Event
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		var ev control.Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, sc.Err()
}
