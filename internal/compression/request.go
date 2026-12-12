package compression

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// Errors DecompressRequest returns; StatusFor maps each to the status the
// client gets.
var (
	// ErrUnsupportedEncoding: the body is encoded with something other
	// than gzip (or with more than one coding).
	ErrUnsupportedEncoding = errors.New("unsupported request Content-Encoding")
	// ErrBodyTooLarge: the body inflates (or arrives) larger than the
	// limit.
	ErrBodyTooLarge = errors.New("decompressed request body too large")
	// ErrCorruptBody: the body isn't valid gzip.
	ErrCorruptBody = errors.New("request body is not valid gzip")
)

// StatusFor is the response status for an error from DecompressRequest:
// 415 for an unsupported encoding, 413 for a body over the limit, 400 for
// a corrupt one.
func StatusFor(err error) int {
	switch {
	case errors.Is(err, ErrUnsupportedEncoding):
		return http.StatusUnsupportedMediaType
	case errors.Is(err, ErrBodyTooLarge):
		return http.StatusRequestEntityTooLarge
	default:
		return http.StatusBadRequest
	}
}

// DecompressRequest inflates req's body if it was sent with
// Content-Encoding: gzip (or x-gzip), returning a copy of req carrying
// the plain body, its real Content-Length, and no Content-Encoding. A
// request without a Content-Encoding (or with identity) is returned as
// it is.
//
// The inflated body is held in memory, so it's capped at maxBytes: a
// body that inflates past it is refused with ErrBodyTooLarge as soon as
// it does, without inflating the rest (a zip bomb costs at most maxBytes
// of memory). The compressed body is capped at maxBytes too, so a stream
// of empty gzip members can't keep the gateway reading forever.
func DecompressRequest(req *http.Request, maxBytes int64) (*http.Request, error) {
	coding, err := requestCoding(req.Header.Values("Content-Encoding"))
	if err != nil || coding == "" {
		return req, err
	}

	body := req.Body
	if body == nil || body == http.NoBody {
		return nil, ErrCorruptBody
	}
	compressed := &limitedReader{r: body, remaining: maxBytes}
	zr, err := gzip.NewReader(compressed)
	if err != nil {
		if compressed.exceeded {
			return nil, ErrBodyTooLarge
		}
		return nil, fmt.Errorf("%w: %v", ErrCorruptBody, err)
	}
	var plain bytes.Buffer
	n, err := io.Copy(&plain, io.LimitReader(zr, maxBytes+1))
	switch {
	case compressed.exceeded, n > maxBytes:
		return nil, ErrBodyTooLarge
	case err != nil:
		return nil, fmt.Errorf("%w: %v", ErrCorruptBody, err)
	}
	_ = body.Close()

	out := req.Clone(req.Context())
	out.Header.Del("Content-Encoding")
	out.Header.Set("Content-Length", strconv.Itoa(plain.Len()))
	out.ContentLength = int64(plain.Len())
	data := plain.Bytes()
	out.Body = io.NopCloser(bytes.NewReader(data))
	out.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil }
	return out, nil
}

// requestCoding is the coding a request body was sent with: "gzip", or
// "" for none (no header, or identity only). Anything else, including
// gzip applied twice or combined with another coding, is unsupported.
func requestCoding(values []string) (string, error) {
	var codings []string
	for _, v := range values {
		for _, c := range strings.Split(v, ",") {
			c = strings.ToLower(strings.TrimSpace(c))
			if c != "" && c != codingIdentity {
				codings = append(codings, c)
			}
		}
	}
	switch {
	case len(codings) == 0:
		return "", nil
	case len(codings) == 1 && (codings[0] == "gzip" || codings[0] == codingXGzip):
		return "gzip", nil
	default:
		return "", fmt.Errorf("%w: %s", ErrUnsupportedEncoding, strings.Join(codings, ", "))
	}
}

// limitedReader reads at most remaining bytes from r, and notes whether
// r had more to give.
type limitedReader struct {
	r         io.Reader
	remaining int64
	exceeded  bool
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.remaining <= 0 {
		var one [1]byte
		if n, _ := l.r.Read(one[:]); n > 0 {
			l.exceeded = true
			return 0, ErrBodyTooLarge
		}
		return 0, io.EOF
	}
	if int64(len(p)) > l.remaining {
		p = p[:l.remaining]
	}
	n, err := l.r.Read(p)
	l.remaining -= int64(n)
	return n, err
}
