package compression

// Negotiate picks the content coding to answer a request with, from the
// algorithms the route allows (most preferred first) and what the client
// accepts. The client's weights decide first; among algorithms it weighs
// the same, the route's order does. "" means no compression: the client
// accepts none of the algorithms, weighs identity above all of them
// ("gzip;q=0.5, identity"), or sent no Accept-Encoding at all (a client
// that doesn't ask, like curl without --compressed, gets the response as
// the backend sent it).
//
// A client that refuses identity ("identity;q=0") and accepts none of
// the algorithms still gets an uncompressed response: RFC 9110 allows
// that instead of a 406, and it's the more useful answer from a gateway.
func Negotiate(algorithms []string, ae AcceptEncoding) string {
	if !ae.Present() {
		return ""
	}
	best, bestQ := "", 0.0
	for _, a := range algorithms {
		if q := ae.Quality(a); q > bestQ {
			best, bestQ = a, q
		}
	}
	if q, listed := ae.q[codingIdentity]; listed && q > bestQ {
		return ""
	}
	return best
}
