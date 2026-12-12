// Package compression implements Gatekeeper's per-route response
// compression (gzip and brotli, negotiated from Accept-Encoding) and
// request body decompression. It knows nothing about routes or the proxy:
// the router builds a Policy from a route's compression section and wraps
// each response writer with it.
package compression

import (
	"strconv"
	"strings"
)

// Content-coding tokens this package understands.
const (
	codingIdentity = "identity"
	codingAny      = "*"
	// codingXGzip is the old alias of gzip that RFC 9110 still asks
	// recipients to treat as gzip.
	codingXGzip = "x-gzip"
)

// AcceptEncoding is a parsed Accept-Encoding request header: which
// content codings the client accepts, and how much it prefers each.
type AcceptEncoding struct {
	// present is false when the request had no Accept-Encoding header.
	present bool
	// q is each coding's quality value, lower-cased, as the client listed
	// it; anyQ is the "*" entry's, when hasAny.
	q      map[string]float64
	anyQ   float64
	hasAny bool
}

// ParseAcceptEncoding parses the Accept-Encoding header values of a
// request (several header lines are combined, as RFC 9110 allows). Each
// element is a coding with an optional ";q=" weight between 0 and 1;
// codings are case-insensitive, x-gzip is read as gzip, and an element
// with a malformed weight is ignored rather than guessed at. Without any
// value, the request had no header at all.
func ParseAcceptEncoding(values []string) AcceptEncoding {
	ae := AcceptEncoding{present: len(values) > 0}
	for _, v := range values {
		for _, elem := range strings.Split(v, ",") {
			coding, q, ok := parseElement(elem)
			if !ok {
				continue
			}
			if coding == codingAny {
				ae.anyQ, ae.hasAny = q, true
				continue
			}
			if ae.q == nil {
				ae.q = map[string]float64{}
			}
			// A coding listed twice keeps its first weight.
			if _, seen := ae.q[coding]; !seen {
				ae.q[coding] = q
			}
		}
	}
	return ae
}

// parseElement reads one "coding;q=0.5" element. ok is false for an
// empty element or one with a malformed weight.
func parseElement(elem string) (coding string, q float64, ok bool) {
	params := strings.Split(elem, ";")
	coding = strings.ToLower(strings.TrimSpace(params[0]))
	if coding == "" || strings.ContainsAny(coding, " \t") {
		return "", 0, false
	}
	if coding == codingXGzip {
		coding = "gzip"
	}
	q = 1
	for _, p := range params[1:] {
		name, value, found := strings.Cut(strings.TrimSpace(p), "=")
		if !found || !strings.EqualFold(strings.TrimSpace(name), "q") {
			continue // an unknown parameter is ignored
		}
		parsed, valid := parseQValue(strings.TrimSpace(value))
		if !valid {
			return "", 0, false
		}
		q = parsed
	}
	return coding, q, true
}

// parseQValue parses a weight as RFC 9110 defines it: 0 or 1 with at
// most three decimals ("0", "0.5", "1.000").
func parseQValue(s string) (float64, bool) {
	if s == "" || len(s) > 5 {
		return 0, false
	}
	if s[0] != '0' && s[0] != '1' {
		return 0, false
	}
	if len(s) > 1 {
		if s[1] != '.' {
			return 0, false
		}
		for _, c := range s[2:] {
			if c < '0' || c > '9' {
				return 0, false
			}
		}
	}
	q, err := strconv.ParseFloat(s, 64)
	if err != nil || q < 0 || q > 1 {
		return 0, false
	}
	return q, true
}

// Present reports whether the request had an Accept-Encoding header.
func (a AcceptEncoding) Present() bool { return a.present }

// Quality is how much the client accepts coding (lower case), from 0
// (not at all) to 1: its own weight if listed, else the "*" weight, else
// 0. Identity is the exception: it's acceptable (weight 1) unless
// explicitly refused with "identity;q=0", or with "*;q=0" and no identity
// entry of its own.
func (a AcceptEncoding) Quality(coding string) float64 {
	if q, ok := a.q[coding]; ok {
		return q
	}
	if a.hasAny {
		if coding == codingIdentity && a.anyQ == 0 {
			return 0
		}
		if coding != codingIdentity {
			return a.anyQ
		}
	}
	if coding == codingIdentity {
		return 1
	}
	return 0
}

// IdentityAcceptable reports whether the client accepts an uncompressed
// response.
func (a AcceptEncoding) IdentityAcceptable() bool { return a.Quality(codingIdentity) > 0 }
