// Package grpcwire holds the parts of the gRPC-over-HTTP/2 wire protocol
// Gatekeeper needs to proxy gRPC without knowing any .proto: recognising
// a gRPC call, status codes and how gateway errors map onto them,
// grpc-message and grpc-timeout encoding, trailers-only responses, and
// relaying length-prefixed messages as opaque bytes.
package grpcwire

import (
	"net/http"
	"strconv"
	"strings"

	"google.golang.org/grpc/codes"
)

// Header names, as net/http canonicalises them. On the wire HTTP/2 sends
// them lower-cased.
const (
	HeaderStatus      = "Grpc-Status"
	HeaderMessage     = "Grpc-Message"
	HeaderTimeout     = "Grpc-Timeout"
	HeaderContentType = "Content-Type"

	// ContentType is the content-type of every gRPC request and response.
	ContentType = "application/grpc"
)

// IsGRPC reports whether r is a gRPC call: a POST over HTTP/2 whose
// content-type is application/grpc, optionally with a codec suffix
// ("application/grpc+proto"). gRPC-Web (application/grpc-web) is not.
func IsGRPC(r *http.Request) bool {
	return r.Method == http.MethodPost && r.ProtoMajor == 2 && IsGRPCContentType(r.Header.Get(HeaderContentType))
}

// SplitMethod splits a gRPC request path, "/pkg.Service/Method", into
// its service and method names.
func SplitMethod(path string) (service, method string, ok bool) {
	rest, ok := strings.CutPrefix(path, "/")
	if !ok {
		return "", "", false
	}
	service, method, ok = strings.Cut(rest, "/")
	if !ok || service == "" || method == "" || strings.Contains(method, "/") {
		return "", "", false
	}
	return service, method, true
}

// IsGRPCContentType reports whether ct is a gRPC content-type.
func IsGRPCContentType(ct string) bool {
	rest, ok := strings.CutPrefix(ct, ContentType)
	if !ok {
		return false
	}
	return rest == "" || rest[0] == '+' || rest[0] == ';'
}

// codeNames are the canonical names of the status codes, as the gRPC
// spec and OpenTelemetry write them.
var codeNames = [...]string{
	codes.OK:                 "OK",
	codes.Canceled:           "CANCELLED",
	codes.Unknown:            "UNKNOWN",
	codes.InvalidArgument:    "INVALID_ARGUMENT",
	codes.DeadlineExceeded:   "DEADLINE_EXCEEDED",
	codes.NotFound:           "NOT_FOUND",
	codes.AlreadyExists:      "ALREADY_EXISTS",
	codes.PermissionDenied:   "PERMISSION_DENIED",
	codes.ResourceExhausted:  "RESOURCE_EXHAUSTED",
	codes.FailedPrecondition: "FAILED_PRECONDITION",
	codes.Aborted:            "ABORTED",
	codes.OutOfRange:         "OUT_OF_RANGE",
	codes.Unimplemented:      "UNIMPLEMENTED",
	codes.Internal:           "INTERNAL",
	codes.Unavailable:        "UNAVAILABLE",
	codes.DataLoss:           "DATA_LOSS",
	codes.Unauthenticated:    "UNAUTHENTICATED",
}

// CodeName returns c's canonical name ("RESOURCE_EXHAUSTED"), or its
// number for a code outside the spec's range.
func CodeName(c codes.Code) string {
	if int(c) < len(codeNames) {
		return codeNames[c]
	}
	return strconv.Itoa(int(c))
}

// IsServerError reports whether c means the server side failed rather
// than the client, which is when the RPC semantic conventions mark a
// server span as an error.
func IsServerError(c codes.Code) bool {
	switch c {
	case codes.Unknown, codes.DeadlineExceeded, codes.Unimplemented, codes.Internal, codes.Unavailable, codes.DataLoss:
		return true
	}
	return false
}

// ParseCode reads a grpc-status value. ok is false if it isn't a number.
func ParseCode(s string) (codes.Code, bool) {
	n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 32)
	if err != nil {
		return codes.Unknown, false
	}
	return codes.Code(n), true
}

// FromHTTPStatus maps the HTTP status of a gateway-originated error (an
// auth refusal, a rate limit, a blocked address, ...) to the gRPC status
// a gRPC client gets instead. It follows the gRPC spec's HTTP mapping,
// except where the gateway knows better what the status means: 429 is a
// rate limit (RESOURCE_EXHAUSTED, not UNAVAILABLE), 413 a size limit, and
// 408 and 504 a deadline.
func FromHTTPStatus(status int) codes.Code {
	switch status {
	case http.StatusOK:
		return codes.OK
	case http.StatusBadRequest:
		return codes.Internal
	case http.StatusUnauthorized:
		return codes.Unauthenticated
	case http.StatusForbidden:
		return codes.PermissionDenied
	case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented:
		return codes.Unimplemented
	case http.StatusRequestTimeout, http.StatusGatewayTimeout:
		return codes.DeadlineExceeded
	case http.StatusRequestEntityTooLarge, http.StatusTooManyRequests:
		return codes.ResourceExhausted
	case 499: // client closed request
		return codes.Canceled
	case http.StatusInternalServerError:
		return codes.Internal
	case http.StatusBadGateway, http.StatusServiceUnavailable:
		return codes.Unavailable
	default:
		return codes.Unknown
	}
}

// EncodeMessage percent-encodes msg for the grpc-message header: every
// byte outside printable ASCII, and '%' itself, becomes %XX.
func EncodeMessage(msg string) string {
	clean := true
	for i := 0; i < len(msg); i++ {
		if c := msg[i]; c < 0x20 || c > 0x7e || c == '%' {
			clean = false
			break
		}
	}
	if clean {
		return msg
	}
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(msg) + 16)
	for i := 0; i < len(msg); i++ {
		c := msg[i]
		if c < 0x20 || c > 0x7e || c == '%' {
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&0xf])
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// DecodeMessage reverses EncodeMessage. A malformed escape is kept as
// written, as the spec asks.
func DecodeMessage(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// WriteTrailersOnly answers a call with a status and no messages: a
// single HEADERS frame (HTTP 200, content-type application/grpc,
// grpc-status, grpc-message) that also ends the stream, as long as the
// handler then returns without writing a body. Anything already in w's
// header map (Retry-After, WWW-Authenticate, ...) goes out with it as
// response metadata.
func WriteTrailersOnly(w http.ResponseWriter, code codes.Code, msg string) {
	h := w.Header()
	h.Del("Content-Length")
	h.Del("X-Content-Type-Options")
	h.Set(HeaderContentType, ContentType)
	h.Set(HeaderStatus, strconv.Itoa(int(code)))
	if msg != "" {
		h.Set(HeaderMessage, EncodeMessage(msg))
	} else {
		h.Del(HeaderMessage)
	}
	w.WriteHeader(http.StatusOK)
}

// SetTrailerStatus records the call's status as trailers, for a response
// whose headers have already been sent.
func SetTrailerStatus(h http.Header, code codes.Code, msg string) {
	h.Set(http.TrailerPrefix+HeaderStatus, strconv.Itoa(int(code)))
	if msg != "" {
		h.Set(http.TrailerPrefix+HeaderMessage, EncodeMessage(msg))
	}
}

// HTTPStatus is the HTTP status that best matches code, for what judges
// a call by HTTP status: OK is 200, UNAVAILABLE is 503, DEADLINE_EXCEEDED
// is 504, and so on (the mapping gRPC's HTTP gateways use).
func HTTPStatus(code codes.Code) int {
	switch code {
	case codes.OK:
		return http.StatusOK
	case codes.Canceled:
		return 499 // client closed request
	case codes.InvalidArgument, codes.FailedPrecondition, codes.OutOfRange:
		return http.StatusBadRequest
	case codes.DeadlineExceeded:
		return http.StatusGatewayTimeout
	case codes.NotFound:
		return http.StatusNotFound
	case codes.AlreadyExists, codes.Aborted:
		return http.StatusConflict
	case codes.PermissionDenied:
		return http.StatusForbidden
	case codes.Unauthenticated:
		return http.StatusUnauthorized
	case codes.ResourceExhausted:
		return http.StatusTooManyRequests
	case codes.Unimplemented:
		return http.StatusNotImplemented
	case codes.Unavailable:
		return http.StatusServiceUnavailable
	default: // UNKNOWN, INTERNAL, DATA_LOSS
		return http.StatusInternalServerError
	}
}
