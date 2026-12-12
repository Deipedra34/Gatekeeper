package compression

import (
	"net/http"
	"strings"
)

// addVary adds Accept-Encoding to the response's Vary header, so caches
// between the gateway and the client keep the compressed and
// uncompressed responses apart. It appends: Vary values the backend set
// are kept, and nothing is added when Accept-Encoding is already listed
// or Vary is "*" (which already covers every request header).
func addVary(h http.Header) {
	for _, v := range h.Values("Vary") {
		for _, field := range strings.Split(v, ",") {
			field = strings.TrimSpace(field)
			if field == "*" || strings.EqualFold(field, "Accept-Encoding") {
				return
			}
		}
	}
	h.Add("Vary", "Accept-Encoding")
}

// weakenETag makes a strong ETag weak once the body it validates has been
// re-encoded: the compressed bytes differ from the ones the backend's
// strong validator promised, but they are the same representation, which
// is what a weak validator says. A weak ETag is left alone, and one that
// isn't a quoted string (so can't be made weak) is dropped rather than
// passed on wrong.
//
// Weak ETags still work for revalidation: If-None-Match uses the weak
// comparison, so a client that sends W/"v1" back gets a 304 from a
// backend whose current ETag is "v1".
func weakenETag(h http.Header) {
	etag := h.Get("ETag")
	switch {
	case etag == "", strings.HasPrefix(etag, "W/"):
	case len(etag) >= 2 && etag[0] == '"' && etag[len(etag)-1] == '"':
		h.Set("ETag", "W/"+etag)
	default:
		h.Del("ETag")
	}
}
