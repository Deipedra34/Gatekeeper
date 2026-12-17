package middleware

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func logLine(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	var buf bytes.Buffer
	handler := RequestLogger(log.New(&buf, "", 0))(h)
	req := httptest.NewRequest(http.MethodGet, "/api/items", nil)
	req.RemoteAddr = "203.0.113.7:4000"
	handler.ServeHTTP(httptest.NewRecorder(), req)
	return strings.TrimSpace(buf.String())
}

func TestRequestLogger_AddsTheVariant(t *testing.T) {
	line := logLine(t, func(w http.ResponseWriter, r *http.Request) {
		NoteVariant(r.Context(), "canary")
		w.WriteHeader(http.StatusAccepted)
	})
	assert.True(t, strings.HasPrefix(line, "GET /api/items 202 "), line)
	assert.True(t, strings.HasSuffix(line, " 203.0.113.7:4000 variant=canary"), line)
}

func TestRequestLogger_LineUnchangedWithoutAVariant(t *testing.T) {
	line := logLine(t, func(w http.ResponseWriter, r *http.Request) {})
	assert.NotContains(t, line, "variant=")
	fields := strings.Fields(line)
	assert.Len(t, fields, 5, "method, path, status, duration, address: as before")
	assert.Equal(t, "203.0.113.7:4000", fields[4])
}

func TestNoteVariant_WithoutTheLoggerIsHarmless(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	NoteVariant(req.Context(), "canary") // must not panic
}

func TestRequestLogger_AddsTheValidationResult(t *testing.T) {
	line := logLine(t, func(w http.ResponseWriter, r *http.Request) {
		NoteValidation(r.Context(), "rejected")
		w.WriteHeader(http.StatusBadRequest)
	})
	assert.True(t, strings.HasPrefix(line, "GET /api/items 400 "), line)
	assert.True(t, strings.HasSuffix(line, " 203.0.113.7:4000 validation=rejected"), line)

	line = logLine(t, func(w http.ResponseWriter, r *http.Request) {
		NoteVariant(r.Context(), "canary")
		NoteValidation(r.Context(), "report_only")
	})
	assert.True(t, strings.HasSuffix(line, " variant=canary validation=report_only"), line)

	NoteValidation(httptest.NewRequest(http.MethodGet, "/", nil).Context(), "rejected") // without the logger: harmless
}

func TestRequestLogger_AddsTheResponseEncoding(t *testing.T) {
	line := logLine(t, func(w http.ResponseWriter, r *http.Request) {
		NoteEncoding(r.Context(), "gzip")
	})
	assert.True(t, strings.HasSuffix(line, " 203.0.113.7:4000 encoding=gzip"), line)

	line = logLine(t, func(w http.ResponseWriter, r *http.Request) {
		NoteVariant(r.Context(), "canary")
		NoteValidation(r.Context(), "passed")
		NoteEncoding(r.Context(), "br")
	})
	assert.True(t, strings.HasSuffix(line, " variant=canary validation=passed encoding=br"), line)

	line = logLine(t, func(w http.ResponseWriter, r *http.Request) {})
	assert.NotContains(t, line, "encoding=", "nothing when the response wasn't compressed")

	NoteEncoding(httptest.NewRequest(http.MethodGet, "/", nil).Context(), "gzip") // without the logger: harmless
}

func TestRequestLogger_AddsWhetherTheRequestWasMirrored(t *testing.T) {
	line := logLine(t, func(w http.ResponseWriter, r *http.Request) {
		NoteMirrored(r.Context(), true)
	})
	assert.True(t, strings.HasSuffix(line, " 203.0.113.7:4000 mirrored=true"), line)

	line = logLine(t, func(w http.ResponseWriter, r *http.Request) {
		NoteVariant(r.Context(), "canary")
		NoteEncoding(r.Context(), "gzip")
		NoteMirrored(r.Context(), false)
	})
	assert.True(t, strings.HasSuffix(line, " variant=canary encoding=gzip mirrored=false"), line)

	line = logLine(t, func(w http.ResponseWriter, r *http.Request) {})
	assert.NotContains(t, line, "mirrored=", "nothing on a route that doesn't mirror")

	NoteMirrored(httptest.NewRequest(http.MethodGet, "/", nil).Context(), true) // without the logger: harmless
}
