package settings

import (
	"fmt"
	"net/http"
)

// The headers that carry a Cloudflare Access service token.
const (
	accessIDHeader     = "CF-Access-Client-Id"
	accessSecretHeader = "CF-Access-Client-Secret"
)

// AccessConfigured reports whether a Cloudflare Access service token is set.
func (s *Settings) AccessConfigured() bool {
	return s.CFAccessClientID.configured() && s.CFAccessClientSecret.configured()
}

// AccessValues returns the current values of the service token, so that a caller
// can check that none of them leaves the proxy. It is empty without a token.
func (s *Settings) AccessValues() []string {
	if !s.AccessConfigured() {
		return nil
	}
	var values []string
	for _, secret := range []*Secret{s.CFAccessClientID, s.CFAccessClientSecret} {
		if value, err := secret.Value(); err == nil && value != "" {
			values = append(values, value)
		}
	}
	return values
}

// WithGrafanaAccess returns base with the Cloudflare Access service token added to
// every request for the Grafana address. Without a token it returns base. The
// headers are set here, never read from GRAFANA_EXTRA_HEADERS, and a request for
// any other host passes through without them.
func (s *Settings) WithGrafanaAccess(base http.RoundTripper) http.RoundTripper {
	if !s.AccessConfigured() || s.GrafanaURL == nil {
		return base
	}
	return &accessTransport{next: base, scheme: s.GrafanaURL.Scheme, host: s.GrafanaURL.Host, id: s.CFAccessClientID, secret: s.CFAccessClientSecret}
}

// accessTransport adds the service token to requests for one host. The host check
// keeps the token from a redirect or a request that goes elsewhere.
type accessTransport struct {
	next         http.RoundTripper
	scheme, host string
	id, secret   *Secret
}

// RoundTrip implements http.RoundTripper.
func (t *accessTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Scheme != t.scheme || request.URL.Host != t.host {
		return t.next.RoundTrip(request)
	}
	id, err := t.id.Value()
	var secret string
	if err == nil {
		secret, err = t.secret.Value()
	}
	if err != nil {
		if request.Body != nil {
			_ = request.Body.Close()
		}
		return nil, fmt.Errorf("read the Cloudflare Access service token: %w", err)
	}
	clone := request.Clone(request.Context())
	clone.Header.Set(accessIDHeader, id)
	clone.Header.Set(accessSecretHeader, secret)
	return t.next.RoundTrip(clone)
}
