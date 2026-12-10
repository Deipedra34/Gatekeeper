package proxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net/http"

	"google.golang.org/grpc/codes"

	"gatekeeper/internal/grpcwire"
	"gatekeeper/internal/lb"
)

// serveRetrying relays a call to a method whose grpc.methods entry sets
// retry_on_unavailable. Only unary calls are ever retried, and only when
// an attempt failed with UNAVAILABLE before the backend sent any response
// — it couldn't be reached, refused the stream, or answered with a
// trailers-only UNAVAILABLE — so the call can't have had an effect the
// client saw. The retry goes to a backend not yet tried, after
// proxy.retry's backoff, for up to proxy.retry.max_retries retries.
//
// To be able to replay it, the request is buffered first. It counts as
// unary once the client has sent exactly one message and closed its
// side; a client that sends a second message is streaming, and its call
// gets a single attempt like any other.
func (c *grpcCall) serveRetrying() {
	raw, unary, err := c.bufferUnary()
	if err != nil {
		c.end(err)
		return
	}
	if !unary {
		c.serveOnce(io.MultiReader(bytes.NewReader(raw), c.req.Body))
		return
	}
	c.recvMsgs.Add(1)
	c.recvBytes.Add(int64(len(raw)))
	c.countMessage(false, int64(len(raw))-grpcwire.PrefixLen)

	maxAttempts := c.t.retry.MaxRetries + 1
	tried := map[*lb.Backend]bool{}
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if attempt > 1 {
			c.t.incRetries()
			if err := waitBackoff(c.ctx, c.t.retry, attempt-1); err != nil {
				c.end(err)
				return
			}
		}
		b, ok := c.pick(tried, attempt)
		if !ok {
			return
		}
		tried[b] = true
		if !c.tryUnary(b, raw, attempt == maxAttempts) {
			return
		}
	}
}

// tryUnary makes one attempt of a buffered unary call on b. It returns
// true when the attempt failed in a way that may be retried and isn't
// the last one; otherwise the call has been answered.
func (c *grpcCall) tryUnary(b *lb.Backend, raw []byte, last bool) (retry bool) {
	defer c.use(b)()
	resp, err := c.roundTrip(b, bytes.NewReader(raw))
	if err != nil {
		if code, _ := backendErrorStatus(err); !last && c.ctx.Err() == nil && code == codes.Unavailable {
			log.Printf("proxy: gRPC backend %s failed %s before answering, retrying: %v", b.Label(), c.req.URL.Path, err)
			c.report(false)
			return true
		}
		c.attemptFailed(b, err)
		return false
	}
	defer resp.Body.Close()
	if !last && unavailableBeforeResponse(resp) {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		c.report(false)
		return true
	}
	c.relayResponse(resp)
	return false
}

// unavailableBeforeResponse reports whether resp is UNAVAILABLE without
// any response: a trailers-only gRPC answer, or a non-gRPC HTTP status
// clients read as UNAVAILABLE.
func unavailableBeforeResponse(resp *http.Response) bool {
	if resp.StatusCode != http.StatusOK {
		return fromBackendHTTPStatus(resp.StatusCode) == codes.Unavailable
	}
	code, ok := grpcwire.ParseCode(resp.Header.Get(grpcwire.HeaderStatus))
	return ok && code == codes.Unavailable
}

// bufferUnary reads the client's request, bounded by the call's message
// size limit, to find out whether it is unary. unary is true when raw is
// exactly one message after which the client closed its side. Otherwise
// raw is what was read so far — to be replayed ahead of the rest of the
// client's stream. It waits for no longer than the call may last.
func (c *grpcCall) bufferUnary() (raw []byte, unary bool, err error) {
	type result struct {
		raw   []byte
		unary bool
		err   error
	}
	ch := make(chan result, 1)
	go func() {
		raw, unary, err := readUnary(c.req.Body, c.maxMessageBytes())
		ch <- result{raw, unary, err}
	}()
	select {
	case r := <-ch:
		return r.raw, r.unary, r.err
	case <-c.ctx.Done():
		// The read ends when the handler returns and the server closes the
		// request body.
		return nil, false, context.Cause(c.ctx)
	}
}

// readUnary reads one message from body and then checks that body ends.
func readUnary(body io.Reader, limit int64) (raw []byte, unary bool, err error) {
	var prefix [grpcwire.PrefixLen]byte
	n, err := io.ReadFull(body, prefix[:])
	switch {
	case err == io.EOF:
		return nil, false, nil // no message at all: nothing to replay
	case err != nil:
		return prefix[:n], false, nil // let the relay report it
	}
	size := int64(binary.BigEndian.Uint32(prefix[1:]))
	if size > limit {
		return nil, false, &grpcwire.MessageTooLargeError{Size: size, Limit: limit}
	}
	raw = make([]byte, grpcwire.PrefixLen+int(size), grpcwire.PrefixLen*2+int(size))
	copy(raw, prefix[:])
	if _, err := io.ReadFull(body, raw[grpcwire.PrefixLen:]); err != nil {
		return nil, false, &grpcwire.ReadError{Err: errors.Join(grpcwire.ErrTruncated, err)}
	}
	n, err = io.ReadFull(body, prefix[:])
	if err == io.EOF {
		return raw, true, nil
	}
	return append(raw, prefix[:n]...), false, nil
}
