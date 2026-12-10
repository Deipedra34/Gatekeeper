package grpcwire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
)

// PrefixLen is the length of the prefix before every gRPC message: one
// flags byte (bit 0: compressed) and a big-endian uint32 length.
const PrefixLen = 5

// MessageTooLargeError is what Relay fails with when a message's prefix
// announces more than the limit allows; nothing of that message has been
// forwarded.
type MessageTooLargeError struct {
	Size, Limit int64
}

func (e *MessageTooLargeError) Error() string {
	return fmt.Sprintf("grpc message of %d bytes exceeds the %d byte limit", e.Size, e.Limit)
}

// ReadError wraps a failure to read from Relay's source, and WriteError a
// failure to write to its destination, so a caller can tell which side
// of the relay broke.
type ReadError struct{ Err error }

func (e *ReadError) Error() string { return "read: " + e.Err.Error() }
func (e *ReadError) Unwrap() error { return e.Err }

// WriteError wraps a failure to write to Relay's destination.
type WriteError struct{ Err error }

func (e *WriteError) Error() string { return "write: " + e.Err.Error() }
func (e *WriteError) Unwrap() error { return e.Err }

// ErrTruncated means the source ended part-way through a message.
var ErrTruncated = errors.New("grpc stream ended in the middle of a message")

// RelayOptions configure Relay.
type RelayOptions struct {
	// MaxMessageBytes caps each message's length; 0 means no cap.
	MaxMessageBytes int64

	// OnMessage, if set, is called with each message's length once its
	// prefix has been read and before any of it is forwarded. A non-nil
	// error stops the relay and is returned as is.
	OnMessage func(size int64) error

	// Flush, if set, is called after each whole message is written, so a
	// streamed message reaches the peer without waiting for the next.
	Flush func() error
}

// Stats count what Relay forwarded.
type Stats struct {
	Messages int64
	Bytes    int64 // prefixes included
}

var bufPool = sync.Pool{New: func() any { b := make([]byte, 32<<10); return &b }}

// Relay copies gRPC messages from src to dst, one at a time, without
// looking inside them, until src ends cleanly at a message boundary
// (nil error). The payload is streamed through a fixed-size buffer, so a
// large message is never held in memory whole.
func Relay(dst io.Writer, src io.Reader, o RelayOptions) (Stats, error) {
	var st Stats
	var prefix [PrefixLen]byte
	bp := bufPool.Get().(*[]byte)
	defer bufPool.Put(bp)
	buf := *bp
	for {
		n, err := io.ReadFull(src, prefix[:])
		switch {
		case err == io.EOF:
			return st, nil
		case errors.Is(err, io.ErrUnexpectedEOF):
			return st, &ReadError{Err: ErrTruncated}
		case err != nil:
			return st, &ReadError{Err: err}
		}
		size := int64(binary.BigEndian.Uint32(prefix[1:]))
		if o.MaxMessageBytes > 0 && size > o.MaxMessageBytes {
			return st, &MessageTooLargeError{Size: size, Limit: o.MaxMessageBytes}
		}
		if o.OnMessage != nil {
			if err := o.OnMessage(size); err != nil {
				return st, err
			}
		}
		if _, err := dst.Write(prefix[:n]); err != nil {
			return st, &WriteError{Err: err}
		}
		copied, err := io.CopyBuffer(writerOnly{dst}, io.LimitReader(src, size), buf)
		st.Bytes += PrefixLen + copied
		if err != nil {
			var we *WriteError
			if errors.As(err, &we) {
				return st, we
			}
			return st, &ReadError{Err: err}
		}
		if copied < size {
			return st, &ReadError{Err: ErrTruncated}
		}
		st.Messages++
		if o.Flush != nil {
			if err := o.Flush(); err != nil {
				return st, &WriteError{Err: err}
			}
		}
	}
}

// writerOnly hides any ReadFrom of the destination, so io.CopyBuffer
// uses the pooled buffer, and tags its errors as write errors.
type writerOnly struct{ w io.Writer }

func (w writerOnly) Write(p []byte) (int, error) {
	n, err := w.w.Write(p)
	if err != nil {
		err = &WriteError{Err: err}
	}
	return n, err
}

// AppendMessage appends payload to b as one uncompressed gRPC message.
func AppendMessage(b, payload []byte) []byte {
	var prefix [PrefixLen]byte
	binary.BigEndian.PutUint32(prefix[1:], uint32(len(payload)))
	return append(append(b, prefix[:]...), payload...)
}
