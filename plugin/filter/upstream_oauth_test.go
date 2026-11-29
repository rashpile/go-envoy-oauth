package filter

import (
	"net/url"
	"strings"
	"testing"

	"github.com/envoyproxy/envoy/contrib/golang/common/go/api"
)

// upstreamOAuthTestPaths are the Mastodon endpoints a cluster hands to its
// upstream in these tests.
var upstreamOAuthTestPaths = []string{"/oauth/authorize", "/oauth/token", "/oauth/revoke"}

// upstreamOAuthHandler is a recordingHandler (session cookie, call counts)
// whose HandleAuthRedirect is loginStubHandler's, so /oauth/login completes as
// a 302 to the IdP and tests can tell a gateway-handled request from a 404.
type upstreamOAuthHandler struct {
	recordingHandler
}

// loginStubAuthURL is the authorization URL loginStubHandler produces.
const loginStubAuthURL = "https://idp.example.com/auth?client_id=gateway&state=login-state-1"

func (h *upstreamOAuthHandler) HandleAuthRedirect(header api.RequestHeaderMap, redirectURI string) error {
	return (&loginStubHandler{secret: "s3cret"}).HandleAuthRedirect(header, redirectURI)
}

// newUpstreamOAuthFilter returns the newMCPTestFilter fixture with cluster
// "pack" stripped of its MCP block, alice allowed, upstreamOAuthTestPaths
// listed, X-User-ID in RemoveHeaders, and h registered as "keycloak".
// configure, when set, adjusts the cluster config further.
func newUpstreamOAuthFilter(t *testing.T, h *upstreamOAuthHandler, configure func(c *OAuthConfig, cc *ClusterConfig)) (*Filter, *captureDecoderCallbacks) {
	t.Helper()
	f, dec := newMCPTestFilter(t, &h.recordingHandler)
	f.providerRegistry.Register("keycloak", h)
	f.config.RemoveHeaders = []string{"X-User-ID"}
	cc := f.config.Clusters["pack"]
	cc.MCP = nil
	cc.AllowedUsers = []string{"alice"}
	cc.UpstreamOAuthPaths = upstreamOAuthTestPaths
	if configure != nil {
		configure(f.config, &cc)
	}
	f.config.Clusters["pack"] = cc
	return f, dec
}

// assertUnknownOAuthEndpoint checks that the gateway answered with its
// unknown-endpoint 404.
func assertUnknownOAuthEndpoint(t *testing.T, status api.StatusType, dec *captureDecoderCallbacks) {
	t.Helper()
	if status != api.LocalReply || dec.statusCode != 404 {
		t.Fatalf("status = %v (reply %d), want the gateway 404", status, dec.statusCode)
	}
	if dec.body != "Not Found: Unknown OAuth endpoint" {
		t.Errorf("body = %q, want the unknown-endpoint 404", dec.body)
	}
}

// assertGatewayLogin checks that /oauth/login reached the gateway's login
// handler: a 302 to the IdP, neither a Continue nor the 404.
func assertGatewayLogin(t *testing.T, status api.StatusType, dec *captureDecoderCallbacks) {
	t.Helper()
	if status != api.LocalReply || dec.statusCode != 302 {
		t.Fatalf("status = %v (reply %d), want the gateway login 302", status, dec.statusCode)
	}
	if got := dec.headers["Location"]; len(got) != 1 || got[0] != loginStubAuthURL {
		t.Errorf("Location = %v, want %q", got, loginStubAuthURL)
	}
}

// assertContinued checks that the request went upstream without a local reply.
func assertContinued(t *testing.T, status api.StatusType, dec *captureDecoderCallbacks) {
	t.Helper()
	if status != api.Continue {
		t.Fatalf("status = %v (reply %d %q), want api.Continue", status, dec.statusCode, dec.body)
	}
	if dec.called {
		t.Errorf("SendLocalReply called with %d, want none", dec.statusCode)
	}
}

// TestUpstreamOAuthPathsRouting checks fixture A: listed paths take the
// cluster's normal flow (exclusions, session, redirect to login), everything
// else under /oauth/ stays with the gateway.
func TestUpstreamOAuthPathsRouting(t *testing.T) {
	excludeTokenRevoke := func(_ *OAuthConfig, cc *ClusterConfig) {
		cc.ExcludePaths = []string{"/oauth/token", "/oauth/revoke"}
	}

	t.Run("listed excluded path continues untouched", func(t *testing.T) {
		h := &upstreamOAuthHandler{}
		f, dec := newUpstreamOAuthFilter(t, h, excludeTokenRevoke)
		basic := "Basic Y2xpZW50OnNlY3JldA=="
		hdr := &capturingHeaderMap{headers: map[string]string{
			":path": "/oauth/token", ":method": "POST",
			"authorization": basic, "X-User-ID": "mallory",
		}}

		assertContinued(t, decodeAndWait(t, f, hdr, dec), dec)
		if got, _ := hdr.Get("authorization"); got != basic {
			t.Errorf("authorization = %q, want the client's %q", got, basic)
		}
		if got, ok := hdr.Get("X-User-ID"); ok {
			t.Errorf("X-User-ID = %q, want the client-sent header removed", got)
		}
		if h.getSessionCookieCalls != 0 {
			t.Errorf("GetSessionCookie calls = %d, want 0 on an excluded path", h.getSessionCookieCalls)
		}
	})

	for _, p := range []string{"/oauth/tokenX", "/oauth/something", "/oauth/authorize/..;/x"} {
		t.Run("not listed "+strings.TrimPrefix(p, "/oauth/"), func(t *testing.T) {
			f, dec := newUpstreamOAuthFilter(t, &upstreamOAuthHandler{}, excludeTokenRevoke)
			hdr := &capturingHeaderMap{headers: map[string]string{":path": p, ":method": "POST"}}
			assertUnknownOAuthEndpoint(t, decodeAndWait(t, f, hdr, dec), dec)
		})
	}

	t.Run("gateway login still handled", func(t *testing.T) {
		f, dec := newUpstreamOAuthFilter(t, &upstreamOAuthHandler{}, excludeTokenRevoke)
		hdr := &capturingHeaderMap{headers: map[string]string{":path": "/oauth/login", ":method": "GET"}}
		assertGatewayLogin(t, decodeAndWait(t, f, hdr, dec), dec)
	})

	const authorizePath = "/oauth/authorize?client_id=x&redirect_uri=y"

	t.Run("listed path without session redirects a browser to login", func(t *testing.T) {
		h := &upstreamOAuthHandler{}
		f, dec := newUpstreamOAuthFilter(t, h, excludeTokenRevoke)
		hdr := &capturingHeaderMap{headers: map[string]string{
			":path": authorizePath, ":method": "GET", "accept": "text/html",
		}}

		status := decodeAndWait(t, f, hdr, dec)
		if status != api.LocalReply || dec.statusCode != 302 {
			t.Fatalf("status = %v (reply %d), want a 302 to login", status, dec.statusCode)
		}
		want := "/oauth/login?redirect_uri=" + url.QueryEscape(authorizePath) + "&provider=keycloak"
		if got := dec.headers["Location"]; len(got) != 1 || got[0] != want {
			t.Errorf("Location = %v, want %q", got, want)
		}
		if h.getSessionCookieCalls != 1 {
			t.Errorf("GetSessionCookie calls = %d, want 1 (session auth must run)", h.getSessionCookieCalls)
		}
	})

	t.Run("listed path without session is 401 for an API client", func(t *testing.T) {
		f, dec := newUpstreamOAuthFilter(t, &upstreamOAuthHandler{}, excludeTokenRevoke)
		hdr := &capturingHeaderMap{headers: map[string]string{":path": authorizePath, ":method": "GET"}}

		status := decodeAndWait(t, f, hdr, dec)
		if status != api.LocalReply || dec.statusCode != 401 {
			t.Fatalf("status = %v (reply %d), want 401", status, dec.statusCode)
		}
	})

	t.Run("listed path with session continues with user headers", func(t *testing.T) {
		h := &upstreamOAuthHandler{}
		h.cookieValue = "s1"
		f, dec := newUpstreamOAuthFilter(t, h, excludeTokenRevoke)
		if err := f.sessionStore.Store(aliceSession()); err != nil {
			t.Fatalf("store session: %v", err)
		}
		hdr := &capturingHeaderMap{headers: map[string]string{
			":path": authorizePath, ":method": "GET", "accept": "text/html",
			"X-User-ID": "mallory",
		}}

		assertContinued(t, decodeAndWait(t, f, hdr, dec), dec)
		if got, _ := hdr.Get("X-User-ID"); got != "user-1" {
			t.Errorf("X-User-ID = %q, want the session's user-1", got)
		}
		if got, _ := hdr.Get("X-User-Username"); got != "alice" {
			t.Errorf("X-User-Username = %q, want alice", got)
		}
	})
}

// TestUpstreamOAuthPathsBroadExclusion checks fixture B: an exclusion that
// covers all of /oauth/ opens only the listed paths, never the gateway's own
// endpoints, unlisted or ambiguous paths.
func TestUpstreamOAuthPathsBroadExclusion(t *testing.T) {
	variants := []struct {
		name      string
		configure func(c *OAuthConfig, cc *ClusterConfig)
	}{
		{"cluster exclude_paths", func(_ *OAuthConfig, cc *ClusterConfig) { cc.ExcludePaths = []string{"/oauth/"} }},
		{"global exclude_paths", func(c *OAuthConfig, _ *ClusterConfig) { c.ExcludePaths = []string{"/oauth/"} }},
		{"cluster exclude", func(_ *OAuthConfig, cc *ClusterConfig) { cc.Exclude = true }},
	}
	for _, v := range variants {
		t.Run(v.name, func(t *testing.T) {
			t.Run("listed path continues", func(t *testing.T) {
				h := &upstreamOAuthHandler{}
				f, dec := newUpstreamOAuthFilter(t, h, v.configure)
				hdr := &capturingHeaderMap{headers: map[string]string{":path": "/oauth/authorize", ":method": "GET"}}
				assertContinued(t, decodeAndWait(t, f, hdr, dec), dec)
				if h.getSessionCookieCalls != 0 {
					t.Errorf("GetSessionCookie calls = %d, want 0 on an excluded path", h.getSessionCookieCalls)
				}
			})
			t.Run("gateway login still handled", func(t *testing.T) {
				f, dec := newUpstreamOAuthFilter(t, &upstreamOAuthHandler{}, v.configure)
				hdr := &capturingHeaderMap{headers: map[string]string{":path": "/oauth/login", ":method": "GET"}}
				assertGatewayLogin(t, decodeAndWait(t, f, hdr, dec), dec)
			})
			for _, p := range []string{"/oauth/x", "/oauth/tokenX", "/oauth/authorize/..;/x"} {
				t.Run("not listed "+strings.TrimPrefix(p, "/oauth/"), func(t *testing.T) {
					f, dec := newUpstreamOAuthFilter(t, &upstreamOAuthHandler{}, v.configure)
					hdr := &capturingHeaderMap{headers: map[string]string{":path": p, ":method": "GET"}}
					assertUnknownOAuthEndpoint(t, decodeAndWait(t, f, hdr, dec), dec)
				})
			}
		})
	}

	t.Run("cluster without the option keeps /oauth/ with the gateway", func(t *testing.T) {
		f, dec := newUpstreamOAuthFilter(t, &upstreamOAuthHandler{}, func(_ *OAuthConfig, cc *ClusterConfig) {
			cc.UpstreamOAuthPaths = nil
			cc.ExcludePaths = []string{"/oauth/"}
		})
		hdr := &capturingHeaderMap{headers: map[string]string{":path": "/oauth/token", ":method": "POST"}}
		assertUnknownOAuthEndpoint(t, decodeAndWait(t, f, hdr, dec), dec)
	})
}
