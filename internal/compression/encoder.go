package compression

import (
	"compress/gzip"
	"fmt"
	"io"
	"sync"
)

// Encoder compresses what's written to it into the writer it was reset
// onto. Flush pushes everything written so far through to that writer
// (so a streamed response reaches the client promptly), and Close
// finishes the stream. Encoders are pooled: get one with NewEncoder and
// hand it back with Release once closed.
type Encoder interface {
	io.WriteCloser
	Flush() error
	Reset(w io.Writer)
}

// encoderPools pools encoders per algorithm and level: setting an encoder
// up (gzip's tables, brotli's window) costs far more than resetting one.
var encoderPools sync.Map // poolKey -> *sync.Pool

type poolKey struct {
	algorithm string
	level     int
}

// newEncoderFuncs builds a fresh encoder for an algorithm at a level.
var newEncoderFuncs = map[string]func(level int) (Encoder, error){
	"gzip": newGzipEncoder,
}

// NewEncoder returns an encoder for algorithm at level, writing to w.
// The level must be one the algorithm supports (the config checks it).
func NewEncoder(algorithm string, level int, w io.Writer) (Encoder, error) {
	key := poolKey{algorithm, level}
	if p, ok := encoderPools.Load(key); ok {
		if enc, ok := p.(*sync.Pool).Get().(Encoder); ok {
			enc.Reset(w)
			return enc, nil
		}
	}
	build, ok := newEncoderFuncs[algorithm]
	if !ok {
		return nil, fmt.Errorf("compression: unsupported algorithm %q", algorithm)
	}
	enc, err := build(level)
	if err != nil {
		return nil, err
	}
	enc.Reset(w)
	return enc, nil
}

// Release returns a closed encoder to its pool. It's reset onto nothing
// first, so the pool never keeps a response writer alive.
func Release(algorithm string, level int, enc Encoder) {
	enc.Reset(io.Discard)
	p, _ := encoderPools.LoadOrStore(poolKey{algorithm, level}, &sync.Pool{})
	p.(*sync.Pool).Put(enc)
}

// newGzipEncoder builds a gzip encoder; *gzip.Writer already has every
// method Encoder needs.
func newGzipEncoder(level int) (Encoder, error) {
	return gzip.NewWriterLevel(io.Discard, level)
}
