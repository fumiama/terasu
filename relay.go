package terasu

import (
	"errors"
	"io"
	"sync"
)

var errRelayClosed = errors.New("relay closed")

type relay struct {
	rmu       sync.Mutex
	wmu       sync.Mutex
	buf       chan []byte
	rem       []byte
	closing   chan struct{}
	closeOnce sync.Once
}

func newrelay() relay {
	return relay{
		buf:     make(chan []byte, 64),
		closing: make(chan struct{}),
	}
}

// Read ...
func (r *relay) Read(p []byte) (n int, err error) {
	r.rmu.Lock()
	defer r.rmu.Unlock()
	switch {
	case len(p) == 0:
		return
	case len(p) <= len(r.rem):
		n = copy(p, r.rem)
		r.rem = r.rem[n:]
		if len(r.rem) == 0 {
			r.rem = nil
		}
		return
	case len(r.rem) > 0:
		n = copy(p, r.rem)
		r.rem = nil
		fallthrough
	default:
		for n < len(p) {
			buf, ok := <-r.buf
			if !ok || len(buf) == 0 {
				err = io.EOF
				return
			}
			switch {
			case len(buf) >= len(p)-n:
				cnt := copy(p[n:], buf)
				n += cnt
				r.rem = buf[cnt:]
				if len(r.rem) == 0 {
					r.rem = nil
				}
				return
			default:
				n += copy(p[n:], buf)
			}
		}
	}
	panic("unexpected")
}

// Write ...
func (r *relay) Write(p []byte) (int, error) {
	r.wmu.Lock()
	defer r.wmu.Unlock()
	select {
	case <-r.closing:
		return 0, errRelayClosed
	default:
	}
	if len(p) == 0 {
		return 0, nil
	}
	buf := append([]byte(nil), p...)
	select {
	case r.buf <- buf:
		return len(buf), nil
	case <-r.closing:
		return 0, errRelayClosed
	}
}

// Close ...
func (r *relay) Close() error {
	r.closeOnce.Do(func() {
		// Wake a blocked writer before taking the send lock. The reader
		// can then drain every queued write from the closed channel.
		close(r.closing)
		r.wmu.Lock()
		close(r.buf)
		r.wmu.Unlock()
	})
	return nil
}
