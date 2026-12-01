package gateway

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	"gatekeeper/internal/config"
	"gatekeeper/internal/introspection"
)

// introspector is the introspector a config uses, with the fingerprint
// of the settings (and secret) it was built from.
type introspector struct {
	in  *introspection.Introspector
	key string
}

// Introspector returns the live token introspector, or nil when no
// endpoint is configured.
func (g *Gateway) Introspector() *introspection.Introspector {
	if cur := g.introspector.Load(); cur != nil {
		return cur.in
	}
	return nil
}

// buildIntrospector returns the introspector cfg needs: nil with no
// endpoint configured; the live one when its settings and client secret
// are unchanged, so its connection pool, circuit breaker, and in-flight
// calls carry over a reload; otherwise a new one, not yet live. fresh
// reports the last case, where the caller must Close it if the reload
// fails.
func (g *Gateway) buildIntrospector(cfg *config.Config) (in *introspector, fresh bool, err error) {
	ic := cfg.Auth.Introspection
	if !ic.Configured() {
		return nil, false, nil
	}
	secret, err := ic.ClientSecret()
	if err != nil {
		return nil, false, err
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%+v", ic) + "\x00" + secret))
	key := hex.EncodeToString(sum[:])
	if cur := g.introspector.Load(); cur != nil && cur.key == key {
		return cur, false, nil
	}
	built, err := introspection.New(ic, g.store, introspection.WithMetrics(g.metrics), introspection.WithStats(g.introspectionStats))
	if err != nil {
		return nil, false, err
	}
	return &introspector{in: built, key: key}, true, nil
}

// introspectionBreakerState is the /metrics source for the endpoint's
// circuit breaker state; false without an endpoint configured.
func (g *Gateway) introspectionBreakerState() (int, bool) {
	in := g.Introspector()
	if in == nil {
		return 0, false
	}
	return int(in.BreakerState()), true
}

// installIntrospector makes in live, retiring the one it replaces once
// requests still using it have had time to finish.
func (g *Gateway) installIntrospector(in *introspector) {
	old := g.introspector.Swap(in)
	if old != nil && old != in {
		time.AfterFunc(retireDelay, old.in.Close)
	}
}

// logIntrospection warns, at startup and on every reload, when tokens go
// to the endpoint over plain http.
func (g *Gateway) logIntrospection(cfg *config.Config) {
	ic := cfg.Auth.Introspection
	if ic.Configured() && ic.Insecure() {
		g.logger.Printf("auth.introspection: WARNING: the endpoint is plain http (allow_insecure_http: true): bearer tokens and the client secret cross the network unencrypted. Never use this outside local development.")
	}
}
