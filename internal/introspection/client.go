// Package introspection validates opaque OAuth2 bearer tokens by asking
// an RFC 7662 token introspection endpoint about them, and caches what
// it says.
//
// Nothing here ever logs, returns in an error, or stores a raw token or
// the client secret: tokens are keyed by their SHA-256, and errors
// describe what went wrong with the endpoint, not what was sent to it.
package introspection

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"gatekeeper/internal/config"
)

// ErrUnavailable is wrapped by every error that means the endpoint
// couldn't give an answer: unreachable, too slow, an unexpected status,
// or an unusable response. The token's validity is then unknown — as
// opposed to an answer of "inactive".
var ErrUnavailable = errors.New("introspection endpoint unavailable")

// unavailable wraps cause as an ErrUnavailable.
func unavailable(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrUnavailable, fmt.Sprintf(format, args...))
}

// Client calls one introspection endpoint over a connection pool of its
// own, so the authorization server's latency never ties up the
// connections to backends (and the other way round).
type Client struct {
	endpoint string
	host     string
	clientID string
	secret   string
	timeout  time.Duration
	maxBytes int64
	http     *http.Client
}

// NewClient builds a client for cfg (defaults applied), authenticating
// with secret.
func NewClient(cfg config.IntrospectionConfig, secret string) (*Client, error) {
	u, err := url.Parse(cfg.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("introspection: endpoint: %w", err)
	}
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   cfg.Timeout.Duration,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          cfg.MaxIdleConns,
		MaxIdleConnsPerHost:   cfg.MaxIdleConns,
		MaxConnsPerHost:       cfg.MaxConns,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   cfg.Timeout.Duration,
		ResponseHeaderTimeout: cfg.Timeout.Duration,
	}
	c := &Client{
		endpoint: cfg.Endpoint,
		host:     u.Host,
		clientID: cfg.ClientID,
		secret:   secret,
		timeout:  cfg.Timeout.Duration,
		maxBytes: cfg.MaxResponseBytes,
	}
	c.http = &http.Client{Transport: transport, CheckRedirect: c.checkRedirect}
	return c, nil
}

// maxRedirects bounds the redirects followed on the endpoint's own host.
const maxRedirects = 3

// errRedirect refuses a redirect the client won't follow.
var errRedirect = errors.New("redirect refused")

// checkRedirect follows a redirect only to the endpoint's own host, on
// the same scheme, a few times at most. A redirect anywhere else could
// hand the token (in a re-sent body) or the client credentials to a host
// they were never meant for, so it fails the call instead.
func (c *Client) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects || req.URL.Host != c.host || req.URL.Scheme != via[0].URL.Scheme {
		return errRedirect
	}
	return nil
}

// Host is the endpoint's host, for traces and the admin API.
func (c *Client) Host() string { return c.host }

// Endpoint is the endpoint URL, which holds no credentials (config
// validation refuses them).
func (c *Client) Endpoint() string { return c.endpoint }

// Call asks the endpoint about token and returns the response body. Any
// failure to get a 200 answer wraps ErrUnavailable.
//
// The request is the one RFC 7662 describes: a form POST of token and
// token_type_hint, authenticated with HTTP Basic using the client ID and
// secret, each form-encoded first as RFC 6749 section 2.3.1 requires.
func (c *Client) Call(ctx context.Context, token string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	form := url.Values{"token": {token}, "token_type_hint": {"access_token"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, unavailable("building the request failed")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "gatekeeper-introspection")
	req.SetBasicAuth(url.QueryEscape(c.clientID), url.QueryEscape(c.secret))

	resp, err := c.http.Do(req)
	if err != nil {
		// Not err itself: it may quote the URL, and never says more than
		// its class anyway.
		return nil, unavailable("request failed: %s", errorClass(err))
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		resp.Body.Close()
		return nil, unavailable("endpoint answered with a redirect (%d)", resp.StatusCode)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, unavailable("endpoint answered %d", resp.StatusCode)
	}
	// At most maxBytes: a misbehaving endpoint can't make the gateway
	// buffer an unbounded response per request.
	body, err := io.ReadAll(io.LimitReader(resp.Body, c.maxBytes+1))
	if err != nil {
		return nil, unavailable("reading the response failed: %s", errorClass(err))
	}
	if int64(len(body)) > c.maxBytes {
		return nil, unavailable("response larger than %d bytes", c.maxBytes)
	}
	return body, nil
}

// errorClass describes err without quoting it.
func errorClass(err error) string {
	var netErr net.Error
	switch {
	case errors.Is(err, errRedirect):
		return "redirect to another host refused"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	}
	return "connection error"
}

// Close releases the client's idle connections.
func (c *Client) Close() { c.http.CloseIdleConnections() }
