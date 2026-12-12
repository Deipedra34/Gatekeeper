package compression

import (
	"mime"
	"strings"
)

// typeMatcher is a compiled content_types allowlist: exact media types
// ("application/json"), whole types ("text/*"), and structured syntax
// suffixes ("application/*+json").
type typeMatcher struct {
	exact    map[string]bool
	wholes   map[string]bool // "text" for "text/*"
	suffixes map[string]bool // "application/+json" for "application/*+json"
}

func newTypeMatcher(patterns []string) typeMatcher {
	m := typeMatcher{exact: map[string]bool{}, wholes: map[string]bool{}, suffixes: map[string]bool{}}
	for _, p := range patterns {
		typ, sub, _ := strings.Cut(strings.ToLower(p), "/")
		switch {
		case sub == "*":
			m.wholes[typ] = true
		case strings.HasPrefix(sub, "*+"):
			m.suffixes[typ+"/"+sub[1:]] = true
		default:
			m.exact[typ+"/"+sub] = true
		}
	}
	return m
}

// allows reports whether mediaType (lower case, without parameters) is
// on the allowlist.
func (m typeMatcher) allows(mediaType string) bool {
	if m.exact[mediaType] {
		return true
	}
	typ, sub, ok := strings.Cut(mediaType, "/")
	if !ok {
		return false
	}
	if m.wholes[typ] {
		return true
	}
	if i := strings.LastIndexByte(sub, '+'); i >= 0 && m.suffixes[typ+"/"+sub[i:]] {
		return true
	}
	return false
}

// mediaType is the Content-Type value's media type, lower case and
// without parameters; "" when it's missing or malformed.
func mediaType(contentType string) string {
	if contentType == "" {
		return ""
	}
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return ""
	}
	return strings.ToLower(mt)
}

// compressedTypes are media types whose bodies are already compressed:
// compressing them again costs CPU and gains nothing, and can even grow
// them. They're never compressed, whatever the allowlist says.
var compressedTypes = map[string]bool{
	"application/zip":              true,
	"application/gzip":             true,
	"application/x-gzip":           true,
	"application/x-bzip2":          true,
	"application/x-xz":             true,
	"application/x-7z-compressed":  true,
	"application/x-rar-compressed": true,
	"application/vnd.rar":          true,
	"application/zstd":             true,
	"application/x-brotli":         true,
	"application/pdf":              true,
	"application/font-woff":        true,
}

// alreadyCompressed reports whether mediaType's bodies are compressed by
// nature: images (except SVG, which is XML text), audio, video, WOFF
// fonts, and archives.
func alreadyCompressed(mediaType string) bool {
	if compressedTypes[mediaType] {
		return true
	}
	typ, sub, _ := strings.Cut(mediaType, "/")
	switch typ {
	case "image":
		return sub != "svg+xml" && sub != "x-icon" && sub != "vnd.microsoft.icon" && sub != "bmp"
	case "audio", "video":
		return true
	case "font":
		return sub == "woff" || sub == "woff2"
	}
	return false
}

// streamingType reports whether mediaType is a stream the client reads
// event by event (Server-Sent Events, multipart replace streams):
// holding any of it back to compress it would delay those events.
func streamingType(mediaType string) bool {
	return mediaType == "text/event-stream" || mediaType == "multipart/x-mixed-replace"
}

// grpcType reports whether mediaType is gRPC's: gRPC compresses its own
// messages, and its framing must reach the client byte for byte.
func grpcType(mediaType string) bool {
	return mediaType == "application/grpc" || strings.HasPrefix(mediaType, "application/grpc+") ||
		strings.HasPrefix(mediaType, "application/grpc-web")
}
