package compression

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func ae(values ...string) AcceptEncoding { return ParseAcceptEncoding(values) }

func TestParseAcceptEncoding_Weights(t *testing.T) {
	a := ae("gzip;q=0.8, br, deflate;q=0")
	assert.True(t, a.Present())
	assert.Equal(t, 0.8, a.Quality("gzip"))
	assert.Equal(t, 1.0, a.Quality("br"), "no weight means 1")
	assert.Equal(t, 0.0, a.Quality("deflate"))
	assert.Equal(t, 0.0, a.Quality("zstd"), "an unlisted coding isn't accepted")
	assert.True(t, a.IdentityAcceptable(), "identity is acceptable unless refused")
}

func TestParseAcceptEncoding_CaseSpacingAndAliases(t *testing.T) {
	a := ae("  GZIP ; Q=0.5 ,BR;q=1.000", "X-Gzip")
	assert.Equal(t, 0.5, a.Quality("gzip"), "the first weight given for a coding wins, x-gzip included")
	assert.Equal(t, 1.0, a.Quality("br"))

	b := ae("x-gzip")
	assert.Equal(t, 1.0, b.Quality("gzip"), "x-gzip means gzip")
}

func TestParseAcceptEncoding_SeveralHeaderLines(t *testing.T) {
	a := ae("gzip;q=0.2", "br;q=0.9")
	assert.Equal(t, 0.2, a.Quality("gzip"))
	assert.Equal(t, 0.9, a.Quality("br"))
}

func TestParseAcceptEncoding_MalformedWeightsAreIgnored(t *testing.T) {
	for _, h := range []string{"gzip;q=2", "gzip;q=-1", "gzip;q=0.12345", "gzip;q=abc", "gzip;q=", "gzip;q=.5", "gzip;q=1.5"} {
		assert.Equal(t, 0.0, ae(h).Quality("gzip"), h)
	}
	a := ae("gzip;q=bad, br")
	assert.Equal(t, 1.0, a.Quality("br"), "one bad element doesn't spoil the others")
	assert.Equal(t, 0.0, ae(",,, ;q=1").Quality("gzip"))
}

func TestParseAcceptEncoding_UnknownParametersAreIgnored(t *testing.T) {
	assert.Equal(t, 0.7, ae("gzip;level=9;q=0.7").Quality("gzip"))
}

func TestParseAcceptEncoding_Wildcard(t *testing.T) {
	a := ae("*;q=0.4, gzip")
	assert.Equal(t, 1.0, a.Quality("gzip"))
	assert.Equal(t, 0.4, a.Quality("br"), "unlisted codings get the * weight")
	assert.True(t, a.IdentityAcceptable(), "* with a weight above 0 leaves identity acceptable")

	b := ae("*;q=0")
	assert.Equal(t, 0.0, b.Quality("br"))
	assert.False(t, b.IdentityAcceptable(), "*;q=0 refuses identity too, unless it's listed")

	c := ae("*;q=0, identity;q=0.5")
	assert.True(t, c.IdentityAcceptable())
}

func TestParseAcceptEncoding_IdentityRefused(t *testing.T) {
	a := ae("gzip, identity;q=0")
	assert.False(t, a.IdentityAcceptable())
	assert.Equal(t, 1.0, a.Quality("gzip"))
}

func TestParseAcceptEncoding_AbsentAndEmpty(t *testing.T) {
	absent := ParseAcceptEncoding(nil)
	assert.False(t, absent.Present())
	assert.True(t, absent.IdentityAcceptable())

	empty := ae("")
	assert.True(t, empty.Present(), "an empty header is still a header: identity only")
	assert.Equal(t, 0.0, empty.Quality("gzip"))
	assert.True(t, empty.IdentityAcceptable())
}

func TestNegotiate(t *testing.T) {
	both := []string{"br", "gzip"}
	gzipFirst := []string{"gzip", "br"}
	cases := []struct {
		name   string
		prefs  []string
		header []string
		want   string
	}{
		{"no header", both, nil, ""},
		{"empty header", both, []string{""}, ""},
		{"gzip only", both, []string{"gzip"}, "gzip"},
		{"br only", both, []string{"br"}, "br"},
		{"equal weights follow the route", both, []string{"gzip, br"}, "br"},
		{"equal weights follow the route, gzip first", gzipFirst, []string{"br, gzip"}, "gzip"},
		{"client weights win over the route", both, []string{"br;q=0.5, gzip"}, "gzip"},
		{"client weights win, the other way", gzipFirst, []string{"gzip;q=0.1, br;q=0.2"}, "br"},
		{"refused coding", both, []string{"br;q=0, gzip;q=0.3"}, "gzip"},
		{"nothing supported", both, []string{"deflate, zstd"}, ""},
		{"route allows gzip only", []string{"gzip"}, []string{"br"}, ""},
		{"wildcard", both, []string{"*"}, "br"},
		{"wildcard refused but gzip listed", both, []string{"*;q=0, gzip"}, "gzip"},
		{"identity refused and gzip accepted", both, []string{"identity;q=0, gzip"}, "gzip"},
		{"identity refused and nothing supported", both, []string{"identity;q=0, zstd"}, ""},
		{"identity preferred", both, []string{"gzip;q=0.5, identity"}, ""},
		{"identity weighed equal", both, []string{"gzip, identity"}, "gzip"},
		{"x-gzip", both, []string{"x-gzip"}, "gzip"},
		{"browser style", both, []string{"gzip, deflate, br, zstd"}, "br"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, Negotiate(tc.prefs, ParseAcceptEncoding(tc.header)))
		})
	}
}
