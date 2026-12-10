package grpcwire

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func messages(payloads ...string) []byte {
	var b []byte
	for _, p := range payloads {
		b = AppendMessage(b, []byte(p))
	}
	return b
}

func TestRelayCopiesMessagesUnchanged(t *testing.T) {
	big := string(bytes.Repeat([]byte("x"), 100<<10)) // more than the relay's buffer
	src := messages("one", "", big, "two")
	var dst bytes.Buffer
	var sizes []int64
	flushes := 0
	st, err := Relay(&dst, bytes.NewReader(src), RelayOptions{
		OnMessage: func(size int64) error { sizes = append(sizes, size); return nil },
		Flush:     func() error { flushes++; return nil },
	})
	require.NoError(t, err)
	assert.Equal(t, src, dst.Bytes(), "the relay never looks inside a message")
	assert.Equal(t, int64(4), st.Messages)
	assert.Equal(t, int64(len(src)), st.Bytes)
	assert.Equal(t, []int64{3, 0, int64(len(big)), 3}, sizes)
	assert.Equal(t, 4, flushes, "flushed after every message")
}

func TestRelayCompressedFlagPassesThrough(t *testing.T) {
	src := messages("zz")
	src[0] = 1 // compressed: the payload is the peers' business
	var dst bytes.Buffer
	_, err := Relay(&dst, bytes.NewReader(src), RelayOptions{})
	require.NoError(t, err)
	assert.Equal(t, src, dst.Bytes())
}

func TestRelayEnforcesMaxMessageBytes(t *testing.T) {
	src := messages("small", "this one is too large")
	var dst bytes.Buffer
	st, err := Relay(&dst, bytes.NewReader(src), RelayOptions{MaxMessageBytes: 10})
	var tooLarge *MessageTooLargeError
	require.ErrorAs(t, err, &tooLarge)
	assert.Equal(t, int64(21), tooLarge.Size)
	assert.Equal(t, int64(10), tooLarge.Limit)
	assert.Equal(t, int64(1), st.Messages)
	assert.Equal(t, messages("small"), dst.Bytes(), "nothing of the large message was forwarded")
}

func TestRelayStopsWhenOnMessageRefuses(t *testing.T) {
	stop := errors.New("stop")
	n := 0
	var dst bytes.Buffer
	_, err := Relay(&dst, bytes.NewReader(messages("a", "b", "c")), RelayOptions{
		OnMessage: func(int64) error {
			n++
			if n == 2 {
				return stop
			}
			return nil
		},
	})
	assert.Same(t, stop, err)
	assert.Equal(t, messages("a"), dst.Bytes())
}

func TestRelayTruncatedStream(t *testing.T) {
	full := messages("hello")
	for _, cut := range []int{2, PrefixLen + 2} { // in the prefix, in the payload
		_, err := Relay(io.Discard, bytes.NewReader(full[:cut]), RelayOptions{})
		var re *ReadError
		require.ErrorAs(t, err, &re, "cut at %d", cut)
		assert.ErrorIs(t, err, ErrTruncated)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("peer gone") }

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("client gone") }

func TestRelayTellsReadAndWriteErrorsApart(t *testing.T) {
	_, err := Relay(failingWriter{}, bytes.NewReader(messages("a")), RelayOptions{})
	var we *WriteError
	assert.ErrorAs(t, err, &we)

	_, err = Relay(io.Discard, failingReader{}, RelayOptions{})
	var re *ReadError
	assert.ErrorAs(t, err, &re)

	_, err = Relay(io.Discard, bytes.NewReader(messages("a")), RelayOptions{Flush: func() error { return errors.New("flush") }})
	assert.ErrorAs(t, err, &we)
}

func TestRelayEmptyStream(t *testing.T) {
	st, err := Relay(io.Discard, bytes.NewReader(nil), RelayOptions{})
	require.NoError(t, err)
	assert.Zero(t, st.Messages)
}
