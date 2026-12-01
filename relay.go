package terasu

import (
	"errors"
	"io"
	"sync"
)

var errRelayClosed = errors.New("relay closed")

type relay struct {
	rmu    sync.Mutex
	wmu    sync.Mutex
	buf    chan []byte
	rem    []byte
	closed bool
}

func newrelay() relay {
	return relay{buf: make(chan []byte, 64)}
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
func (r *relay) Write(p []byte) (n int, err error) {
	r.wmu.Lock()
	defer r.wmu.Unlock()
	if r.closed {
		return 0, errRelayClosed
	}
	buf := make([]byte, len(p))
	n = copy(buf, p)
	r.buf <- buf
	return
}

// Close ...
func (r *relay) Close() error {
	r.wmu.Lock()
	defer r.wmu.Unlock()
	if !r.closed {
		r.closed = true
		close(r.buf)
	}
	return nil
}
