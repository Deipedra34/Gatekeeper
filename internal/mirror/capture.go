package mirror

import (
	"io"
	"net/http"
	"sync"
	"time"
)

// Response is what's kept of a response for comparing: the status, the
// headers, at most the compare limit of the body, and how long it took.
type Response struct {
	Status  int
	Header  http.Header
	Body    []byte
	Latency time.Duration
	// Truncated is true when the body was longer than the limit; its
	// prefix in Body can't be compared.
	Truncated bool
	// Size is the body's full length as far as it was read.
	Size int64
}

// ReadCapped reads all of r, keeping at most limit bytes of it, so a
// mirrored response's connection can be reused however long its body.
func ReadCapped(r io.Reader, limit int64) (body []byte, size int64, truncated bool, err error) {
	if limit < 0 {
		limit = 0
	}
	buf := make([]byte, 0, min(limit, 4096))
	lr := &cappedWriter{limit: limit, buf: buf}
	size, err = io.Copy(lr, r)
	return lr.buf, size, lr.truncated, err
}

type cappedWriter struct {
	limit     int64
	buf       []byte
	truncated bool
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	room := w.limit - int64(len(w.buf))
	switch {
	case room <= 0:
		if len(p) > 0 {
			w.truncated = true
		}
	case int64(len(p)) > room:
		w.buf = append(w.buf, p[:room]...)
		w.truncated = true
	default:
		w.buf = append(w.buf, p...)
	}
	return len(p), nil
}

// CaptureBody wraps the primary response's body so that, as the reverse
// proxy streams it to the client, up to limit bytes are kept on the side.
// The client's copy is untouched and isn't held back: bytes are recorded
// as they pass. done is called once, when the body is closed, with what
// was kept; a body closed before its end (the client went away) counts
// as truncated, since what was kept isn't the whole of it.
func CaptureBody(body io.ReadCloser, limit int64, done func(kept []byte, size int64, truncated bool)) io.ReadCloser {
	return &captureBody{ReadCloser: body, w: cappedWriter{limit: limit}, done: done}
}

type captureBody struct {
	io.ReadCloser
	w    cappedWriter
	size int64
	eof  bool
	once sync.Once
	done func([]byte, int64, bool)
}

func (c *captureBody) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	if n > 0 {
		c.size += int64(n)
		_, _ = c.w.Write(p[:n])
	}
	if err == io.EOF {
		c.eof = true
	}
	return n, err
}

func (c *captureBody) Close() error {
	err := c.ReadCloser.Close()
	c.once.Do(func() { c.done(c.w.buf, c.size, c.w.truncated || !c.eof) })
	return err
}
