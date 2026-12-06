package terasu

import (
	"errors"
	"io"
	"testing"
	"time"
)

func TestRelayCloseWithFullBuffer(t *testing.T) {
	r := newrelay()
	for i := 0; i < cap(r.buf); i++ {
		if _, err := r.Write([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}

	writeResult := make(chan error, 1)
	go func() {
		_, err := r.Write([]byte{0xff})
		writeResult <- err
	}()

	// Wait for the writer to hold the send lock while the queue is full.
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for r.wmu.TryLock() {
		r.wmu.Unlock()
		select {
		case <-tick.C:
		case <-deadline.C:
			t.Fatal("writer did not block on the full relay")
		}
	}

	closed := make(chan struct{})
	go func() {
		_ = r.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-deadline.C:
		t.Fatal("Close blocked behind a queued writer")
	}
	if err := <-writeResult; !errors.Is(err, errRelayClosed) {
		t.Fatalf("blocked Write error = %v, want %v", err, errRelayClosed)
	}
	queued, err := io.ReadAll(&r)
	if err != nil || len(queued) != cap(r.buf) {
		t.Fatalf("drained %d bytes, err = %v", len(queued), err)
	}
	for i, b := range queued {
		if b != byte(i) {
			t.Fatalf("byte %d = %d, want %d", i, b, i)
		}
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
}
