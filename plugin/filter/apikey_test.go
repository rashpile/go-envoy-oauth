package filter

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/envoyproxy/envoy/contrib/golang/common/go/api"
	"github.com/rashpile/go-envoy-oauth/plugin/oauth"
	"github.com/rashpile/go-envoy-oauth/plugin/session"
)

// offlineJWT returns an unsigned three-part JWT whose payload carries the
// given typ claim (no typ claim when typ is empty).
func offlineJWT(typ string) string {
	claims := map[string]string{"sub": "user-1"}
	if typ != "" {
		claims["typ"] = typ
	}
	payload, _ := json.Marshal(claims)
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"HS512","typ":"JWT"}`)) + "." + enc(payload) + ".sig"
}

func TestIsOfflineToken(t *testing.T) {
	enc := base64.RawURLEncoding.EncodeToString
	cases := []struct {
		name  string
		token string
		want  bool
	}{
		{"offline", offlineJWT("Offline"), true},
		{"lowercase offline", offlineJWT("offline"), false},
		{"refresh", offlineJWT("Refresh"), false},
		{"bearer", offlineJWT("Bearer"), false},
		{"id", offlineJWT("ID"), false},
		{"missing typ", offlineJWT(""), false},
		{"not a jwt", "not-a-jwt", false},
		{"two parts", enc([]byte(`{"alg":"HS512"}`)) + "." + enc([]byte(`{"typ":"Offline"}`)), false},
		{"bad base64", "aGVhZGVy.!!!.sig", false},
		{"bad json", "aGVhZGVy." + enc([]byte(`{"typ":`)) + ".sig", false},
		{"empty", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isOfflineToken(tc.token); got != tc.want {
				t.Errorf("isOfflineToken(%q) = %v, want %v", tc.token, got, tc.want)
			}
		})
	}
}

func TestExtractAPITokenPrecedence(t *testing.T) {
	offline := offlineJWT("Offline")
	access := offlineJWT("Bearer")
	cases := []struct {
		name       string
		headers    map[string]string
		want       string
		wantSource apiKeySource
	}{
		{
			name:       "offline bearer alone",
			headers:    map[string]string{"authorization": "Bearer " + offline},
			want:       offline,
			wantSource: apiKeyFromBearer,
		},
		{
			name:       "offline bearer wins over api-key",
			headers:    map[string]string{"authorization": "Bearer " + offline, "api-key": "upstream-key"},
			want:       offline,
			wantSource: apiKeyFromBearer,
		},
		{
			name:       "offline bearer wins over x-api-key",
			headers:    map[string]string{"authorization": "Bearer " + offline, "x-api-key": "upstream-key"},
			want:       offline,
			wantSource: apiKeyFromBearer,
		},
		{
			name:       "offline bearer wins over query parameter",
			headers:    map[string]string{"authorization": "Bearer " + offline, ":path": "/v1/items?auth-api-key=Q"},
			want:       offline,
			wantSource: apiKeyFromBearer,
		},
		{
			name:       "access token bearer is skipped for api-key",
			headers:    map[string]string{"authorization": "Bearer " + access, "api-key": "K"},
			want:       "K",
			wantSource: apiKeyFromAPIKey,
		},
		{
			name:    "access token bearer alone is not an api key",
			headers: map[string]string{"authorization": "Bearer " + access},
		},
		{
			name:       "api-key wins over x-api-key and query",
			headers:    map[string]string{"api-key": "K", "x-api-key": "X", ":path": "/v1?auth-api-key=Q"},
			want:       "K",
			wantSource: apiKeyFromAPIKey,
		},
		{
			name:       "x-api-key wins over query",
			headers:    map[string]string{"x-api-key": "X", ":path": "/v1?auth-api-key=Q"},
			want:       "X",
			wantSource: apiKeyFromXAPIKey,
		},
		{
			name:       "query parameter",
			headers:    map[string]string{":path": "/v1?x=1&auth-api-key=Q"},
			want:       "Q",
			wantSource: apiKeyFromQuery,
		},
	}
	f := &Filter{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hdr := &capturingHeaderMap{headers: tc.headers}
			if got, source := f.extractAPIToken(hdr); got != tc.want || source != tc.wantSource {
				t.Errorf("extractAPIToken() = (%q, %q), want (%q, %q)", got, source, tc.want, tc.wantSource)
			}
		})
	}
}

func TestRemoveRawQueryParam(t *testing.T) {
	cases := []struct {
		name  string
		path  string
		value string
		want  string
	}{
		{
			name:  "middle segment",
			path:  "/v1/items?sort=-date&auth-api-key=K&redirect=false&filter=a/b",
			value: "K",
			want:  "/v1/items?sort=-date&redirect=false&filter=a/b",
		},
		{
			name:  "only param drops the question mark",
			path:  "/v1/items?auth-api-key=K",
			value: "K",
			want:  "/v1/items",
		},
		{
			name:  "every matching segment",
			path:  "/v1?auth-api-key=K&x=1&auth-api-key=K",
			value: "K",
			want:  "/v1?x=1",
		},
		{
			name:  "percent-encoded key and value",
			path:  "/v1?auth%2Dapi%2Dkey=K%2E1&x=1",
			value: "K.1",
			want:  "/v1?x=1",
		},
		{
			name:  "non-matching value kept",
			path:  "/v1?auth-api-key=other&x=1",
			value: "K",
			want:  "/v1?auth-api-key=other&x=1",
		},
		{
			name:  "unusual encodings left byte for byte",
			path:  "/v1?q=a%20b&flag&auth-api-key=K&x=1;y=2&z=a+b",
			value: "K",
			want:  "/v1?q=a%20b&flag&x=1;y=2&z=a+b",
		},
		{
			name:  "segment that fails to unescape kept",
			path:  "/v1?bad=%zz&auth-api-key=K",
			value: "K",
			want:  "/v1?bad=%zz",
		},
		{
			name:  "no query",
			path:  "/v1/items",
			value: "K",
			want:  "/v1/items",
		},
		{
			name:  "empty query",
			path:  "/v1/items?",
			value: "K",
			want:  "/v1/items?",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := removeRawQueryParam(tc.path, "auth-api-key", tc.value); got != tc.want {
				t.Errorf("removeRawQueryParam(%q) = %q, want %q", tc.path, got, tc.want)
			}
		})
	}
}

// setCountingHeaderMap counts Set calls, so a test can tell a rewrite of
// :path to the same value from no rewrite at all.
type setCountingHeaderMap struct {
	*capturingHeaderMap
	sets map[string]int
}

func (s *setCountingHeaderMap) Set(key, value string) {
	s.sets[key]++
	s.capturingHeaderMap.Set(key, value)
}

func TestScrubAPIToken(t *testing.T) {
	cases := []struct {
		name     string
		headers  map[string]string
		want     map[string]string
		pathSets int
	}{
		{
			name:    "matching api-key removed",
			headers: map[string]string{":path": "/v1", "api-key": "K"},
			want:    map[string]string{":path": "/v1"},
		},
		{
			name:    "matching x-api-key removed",
			headers: map[string]string{":path": "/v1", "x-api-key": "K"},
			want:    map[string]string{":path": "/v1"},
		},
		{
			name:    "non-matching x-api-key kept",
			headers: map[string]string{":path": "/v1", "api-key": "K", "x-api-key": "upstream-key"},
			want:    map[string]string{":path": "/v1", "x-api-key": "upstream-key"},
		},
		{
			name:     "path holding the token rewritten",
			headers:  map[string]string{":path": "/v1?auth-api-key=K&x=1"},
			want:     map[string]string{":path": "/v1?x=1"},
			pathSets: 1,
		},
		{
			name:    "path holding another key left alone",
			headers: map[string]string{":path": "/v1?auth-api-key=other&x=1"},
			want:    map[string]string{":path": "/v1?auth-api-key=other&x=1"},
		},
		{
			name:    "authorization left for the exchange to overwrite",
			headers: map[string]string{":path": "/v1", "authorization": "Bearer K"},
			want:    map[string]string{":path": "/v1", "authorization": "Bearer K"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hdr := &setCountingHeaderMap{
				capturingHeaderMap: &capturingHeaderMap{headers: tc.headers},
				sets:               map[string]int{},
			}
			(&Filter{}).scrubAPIToken(hdr, "K")
			if !reflect.DeepEqual(hdr.headers, tc.want) {
				t.Errorf("headers = %v, want %v", hdr.headers, tc.want)
			}
			if hdr.sets[":path"] != tc.pathSets {
				t.Errorf(":path set %d times, want %d", hdr.sets[":path"], tc.pathSets)
			}
		})
	}
}

// apiKeyStubHandler exchanges API keys for accessToken (or fails with
// exchangeErr), accepts any bearer token as sess, and records what it saw.
type apiKeyStubHandler struct {
	mockOAuthHandler
	accessToken           string
	exchangeErr           error
	exchanged             []string
	validated             []string
	sess                  *session.Session
	getSessionCookieCalls int
}

func (h *apiKeyStubHandler) ExchangeRefreshToken(_ context.Context, token string) (string, error) {
	h.exchanged = append(h.exchanged, token)
	if h.exchangeErr != nil {
		return "", h.exchangeErr
	}
	return h.accessToken, nil
}

func (h *apiKeyStubHandler) ValidateBearerToken(_ context.Context, token string) (*session.Session, error) {
	h.validated = append(h.validated, token)
	if h.sess == nil {
		return nil, errors.New("stub: token refused")
	}
	return h.sess, nil
}

// ValidateBearerTokenForResource is the MCP path's validator; it behaves and
// records like ValidateBearerToken.
func (h *apiKeyStubHandler) ValidateBearerTokenForResource(ctx context.Context, token, _ string) (*session.Session, error) {
	return h.ValidateBearerToken(ctx, token)
}

func (h *apiKeyStubHandler) GetSessionCookie(_ api.RequestHeaderMap) (string, error) {
	h.getSessionCookieCalls++
	return "", errors.New("stub: no cookie")
}

// SetSessionCookie succeeds, so the query-key login goes on to its redirect.
func (h *apiKeyStubHandler) SetSessionCookie(_ api.RequestHeaderMap, _ string) error {
	return nil
}

// FormatSessionCookie returns a cookie a test can match on the redirect.
func (h *apiKeyStubHandler) FormatSessionCookie(sessionID string) string {
	return "session=" + sessionID
}

// newAPIKeyFilter is newMCPGuardFilter without the mcp block and with API
// keys and bearer tokens enabled.
func newAPIKeyFilter(t *testing.T, h oauth.OAuthHandler) (*Filter, *captureDecoderCallbacks) {
	t.Helper()
	f, dec := newMCPGuardFilter(t, h)
	cc := f.config.Clusters["pack"]
	cc.MCP = nil
	f.config.Clusters["pack"] = cc
	f.config.EnableAPIKey = true
	f.config.EnableBearerToken = true
	return f, dec
}

func TestDecodeHeadersConsumesAPIKey(t *testing.T) {
	const access = "access-token"
	offline := offlineJWT("Offline")
	bearerAccess := offlineJWT("Bearer")
	cases := []struct {
		name          string
		headers       map[string]string
		wantExchanged []string
		wantValidated []string
		wantHeaders   map[string]string
		wantAbsent    []string
	}{
		{
			name:          "offline bearer exchanged",
			headers:       map[string]string{"authorization": "Bearer " + offline},
			wantExchanged: []string{offline},
			wantValidated: []string{access},
			wantHeaders:   map[string]string{"authorization": "Bearer " + access, ":path": "/v1/items"},
		},
		{
			name:          "offline bearer keeps the upstream's x-api-key",
			headers:       map[string]string{"authorization": "Bearer " + offline, "x-api-key": "upstream-key"},
			wantExchanged: []string{offline},
			wantValidated: []string{access},
			wantHeaders:   map[string]string{"authorization": "Bearer " + access, "x-api-key": "upstream-key"},
		},
		{
			name:          "api-key removed after the exchange",
			headers:       map[string]string{"api-key": "K"},
			wantExchanged: []string{"K"},
			wantValidated: []string{access},
			wantHeaders:   map[string]string{"authorization": "Bearer " + access},
			wantAbsent:    []string{"api-key"},
		},
		{
			name:          "query key removed when not redirected",
			headers:       map[string]string{":path": "/v1/items?auth-api-key=K&redirect=false&x=1"},
			wantExchanged: []string{"K"},
			wantValidated: []string{access},
			wantHeaders:   map[string]string{"authorization": "Bearer " + access, ":path": "/v1/items?redirect=false&x=1"},
		},
		{
			name:          "bearer access token is not exchanged",
			headers:       map[string]string{"authorization": "Bearer " + bearerAccess},
			wantValidated: []string{bearerAccess},
			wantHeaders:   map[string]string{"authorization": "Bearer " + bearerAccess},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := &apiKeyStubHandler{accessToken: access, sess: aliceSession()}
			f, dec := newAPIKeyFilter(t, h)
			headers := map[string]string{":path": "/v1/items", ":method": "GET"}
			for k, v := range tc.headers {
				headers[k] = v
			}
			hdr := &capturingHeaderMap{headers: headers}

			if result := decodeAndWait(t, f, hdr, dec); result != api.Continue {
				t.Fatalf("DecodeHeaders = %v (status %d), want the request to continue", result, dec.statusCode)
			}
			if !reflect.DeepEqual(h.exchanged, tc.wantExchanged) {
				t.Errorf("exchanged = %q, want %q", h.exchanged, tc.wantExchanged)
			}
			if !reflect.DeepEqual(h.validated, tc.wantValidated) {
				t.Errorf("validated = %q, want %q", h.validated, tc.wantValidated)
			}
			for name, want := range tc.wantHeaders {
				if got := hdr.headers[name]; got != want {
					t.Errorf("%s = %q, want %q", name, got, want)
				}
			}
			for _, name := range tc.wantAbsent {
				if got, ok := hdr.headers[name]; ok {
					t.Errorf("%s = %q, want it removed", name, got)
				}
			}
		})
	}
}

// TestDecodeHeadersQueryKeyRedirect pins the query-key login: a key taken
// from ?auth-api-key= gets a session cookie and a 302 to the URL without it.
// A key taken from Authorization, api-key or x-api-key is forwarded even when
// the URL also carries an auth-api-key it did not use.
func TestDecodeHeadersQueryKeyRedirect(t *testing.T) {
	const access = "access-token"
	offline := offlineJWT("Offline")
	const withUnusedKey = "/v1/items?auth-api-key=Q&x=1"
	cases := []struct {
		name          string
		headers       map[string]string
		wantExchanged string
		wantLocation  string // empty: the request is forwarded
		wantHeaders   map[string]string
		wantAbsent    []string
	}{
		{
			name:          "query key redirects to the clean URL with a session cookie",
			headers:       map[string]string{":path": "/v1/items?auth-api-key=K&x=1"},
			wantExchanged: "K",
			wantLocation:  "/v1/items?x=1",
		},
		{
			name:          "offline bearer with an unused query key is forwarded",
			headers:       map[string]string{"authorization": "Bearer " + offline, ":path": withUnusedKey},
			wantExchanged: offline,
			wantHeaders:   map[string]string{"authorization": "Bearer " + access, ":path": withUnusedKey},
		},
		{
			name:          "api-key with an unused query key is forwarded",
			headers:       map[string]string{"api-key": "K", ":path": withUnusedKey},
			wantExchanged: "K",
			wantHeaders:   map[string]string{"authorization": "Bearer " + access, ":path": withUnusedKey},
			wantAbsent:    []string{"api-key"},
		},
		{
			name:          "x-api-key with an unused query key is forwarded",
			headers:       map[string]string{"x-api-key": "K", ":path": withUnusedKey},
			wantExchanged: "K",
			wantHeaders:   map[string]string{"authorization": "Bearer " + access, ":path": withUnusedKey},
			wantAbsent:    []string{"x-api-key"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sess := aliceSession()
			sess.ID = "alice-session-1" // the redirect logs sess.ID[:8]
			h := &apiKeyStubHandler{accessToken: access, sess: sess}
			f, dec := newAPIKeyFilter(t, h)
			f.config.SessionStore = f.sessionStore
			headers := map[string]string{":method": "GET"}
			for k, v := range tc.headers {
				headers[k] = v
			}
			hdr := &capturingHeaderMap{headers: headers}

			result := decodeAndWait(t, f, hdr, dec)
			if !reflect.DeepEqual(h.exchanged, []string{tc.wantExchanged}) {
				t.Errorf("exchanged = %q, want [%q]", h.exchanged, tc.wantExchanged)
			}
			stored, storeErr := f.sessionStore.Get(sess.ID)

			if tc.wantLocation == "" {
				if result != api.Continue {
					t.Fatalf("DecodeHeaders = %v (status %d, location %q), want the request forwarded",
						result, dec.statusCode, dec.headers["Location"])
				}
				if storeErr == nil {
					t.Errorf("session stored for a forwarded request")
				}
				for name, want := range tc.wantHeaders {
					if got := hdr.headers[name]; got != want {
						t.Errorf("%s = %q, want %q", name, got, want)
					}
				}
				for _, name := range tc.wantAbsent {
					if got, ok := hdr.headers[name]; ok {
						t.Errorf("%s = %q, want it removed", name, got)
					}
				}
				return
			}

			if result != api.LocalReply || dec.statusCode != 302 {
				t.Fatalf("DecodeHeaders = %v (status %d), want a 302", result, dec.statusCode)
			}
			if got := dec.headers["Location"]; !reflect.DeepEqual(got, []string{tc.wantLocation}) {
				t.Errorf("Location = %q, want %q", got, tc.wantLocation)
			}
			if got := dec.headers["Set-Cookie"]; !reflect.DeepEqual(got, []string{"session=" + sess.ID}) {
				t.Errorf("Set-Cookie = %q, want %q", got, "session="+sess.ID)
			}
			if storeErr != nil || stored.RefreshToken != tc.wantExchanged || stored.Token != access {
				t.Errorf("stored session = %+v (err %v), want refresh token %q and access token %q",
					stored, storeErr, tc.wantExchanged, access)
			}
		})
	}
}

func TestDecodeHeadersFailedAPIKeyExchange(t *testing.T) {
	offline := offlineJWT("Offline")
	bearerAccess := offlineJWT("Bearer")
	cases := []struct {
		name            string
		headers         map[string]string
		wantResult      api.StatusType
		wantStatus      int
		wantValidated   []string
		wantHeaders     map[string]string
		wantCookieCalls int
	}{
		{
			name:        "offline bearer rejected at once",
			headers:     map[string]string{"authorization": "Bearer " + offline},
			wantResult:  api.LocalReply,
			wantStatus:  401,
			wantHeaders: map[string]string{"authorization": "Bearer " + offline},
		},
		{
			name:            "api-key kept and falls through to the cookie check",
			headers:         map[string]string{"api-key": "K"},
			wantResult:      api.LocalReply,
			wantStatus:      401,
			wantHeaders:     map[string]string{"api-key": "K"},
			wantCookieCalls: 1,
		},
		{
			name:            "x-api-key kept and falls through to the cookie check",
			headers:         map[string]string{"x-api-key": "K"},
			wantResult:      api.LocalReply,
			wantStatus:      401,
			wantHeaders:     map[string]string{"x-api-key": "K"},
			wantCookieCalls: 1,
		},
		{
			name:            "query key kept and falls through to the cookie check",
			headers:         map[string]string{":path": "/v1/items?auth-api-key=K"},
			wantResult:      api.LocalReply,
			wantStatus:      401,
			wantHeaders:     map[string]string{":path": "/v1/items?auth-api-key=K"},
			wantCookieCalls: 1,
		},
		{
			// Not an offline token, so it was taken from api-key: the
			// bearer branch still gets to validate it.
			name:          "api-key equal to a non-offline bearer falls through to bearer validation",
			headers:       map[string]string{"api-key": bearerAccess, "authorization": "Bearer " + bearerAccess},
			wantResult:    api.Continue,
			wantValidated: []string{bearerAccess},
			wantHeaders:   map[string]string{"api-key": bearerAccess, "authorization": "Bearer " + bearerAccess},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := &apiKeyStubHandler{exchangeErr: errors.New("stub: invalid_grant"), sess: aliceSession()}
			f, dec := newAPIKeyFilter(t, h)
			headers := map[string]string{":path": "/v1/items", ":method": "GET"}
			for k, v := range tc.headers {
				headers[k] = v
			}
			hdr := &capturingHeaderMap{headers: headers}

			if result := decodeAndWait(t, f, hdr, dec); result != tc.wantResult || dec.statusCode != tc.wantStatus {
				t.Fatalf("DecodeHeaders = %v (status %d), want %v (status %d)", result, dec.statusCode, tc.wantResult, tc.wantStatus)
			}
			if len(h.exchanged) != 1 {
				t.Errorf("exchanged = %q, want one exchange", h.exchanged)
			}
			if !reflect.DeepEqual(h.validated, tc.wantValidated) {
				t.Errorf("validated = %q, want %q", h.validated, tc.wantValidated)
			}
			if h.getSessionCookieCalls != tc.wantCookieCalls {
				t.Errorf("GetSessionCookie called %d times, want %d", h.getSessionCookieCalls, tc.wantCookieCalls)
			}
			for name, want := range tc.wantHeaders {
				if got := hdr.headers[name]; got != want {
					t.Errorf("%s = %q, want %q", name, got, want)
				}
			}
		})
	}
}

// TestDecodeHeadersRoutesWithoutAPIKeyExchange pins the routes that never
// exchange an API key: excluded paths forward every key as is, while MCP paths
// and WebSocket upgrades ignore api-key, x-api-key and query keys and check a
// key in Authorization as a JWT. A real validator refuses the HS512 offline
// token, so the stub refuses it there (sess nil).
func TestDecodeHeadersRoutesWithoutAPIKeyExchange(t *testing.T) {
	offline := offlineJWT("Offline")
	bearerAccess := offlineJWT("Bearer")
	withUpgrade := func(extra map[string]string) map[string]string {
		h := map[string]string{"connection": "Upgrade", "upgrade": "websocket"}
		for k, v := range extra {
			h[k] = v
		}
		return h
	}
	keys := map[string]string{"authorization": "Bearer " + bearerAccess, "api-key": "K", "x-api-key": "X"}
	cases := []struct {
		name          string
		path          string
		headers       map[string]string
		refuse        bool
		wantResult    api.StatusType
		wantStatus    int
		wantValidated []string
	}{
		{
			name:       "excluded path forwards an offline bearer",
			path:       "/public/x",
			headers:    map[string]string{"authorization": "Bearer " + offline},
			wantResult: api.Continue,
		},
		{
			name:          "websocket checks an offline bearer as a JWT",
			path:          "/ws",
			headers:       withUpgrade(map[string]string{"authorization": "Bearer " + offline}),
			refuse:        true,
			wantResult:    api.LocalReply,
			wantStatus:    401,
			wantValidated: []string{offline},
		},
		{
			name:          "websocket ignores api-key, x-api-key and query keys",
			path:          "/ws?auth-api-key=Q",
			headers:       withUpgrade(keys),
			wantResult:    api.Continue,
			wantValidated: []string{bearerAccess},
		},
		{
			name:          "mcp checks an offline bearer as a JWT",
			path:          "/mcp",
			headers:       map[string]string{"authorization": "Bearer " + offline},
			refuse:        true,
			wantResult:    api.LocalReply,
			wantStatus:    401,
			wantValidated: []string{offline},
		},
		{
			name:          "mcp ignores api-key, x-api-key and query keys",
			path:          "/mcp?auth-api-key=Q",
			headers:       keys,
			wantResult:    api.Continue,
			wantValidated: []string{bearerAccess},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := &apiKeyStubHandler{accessToken: "access-token"}
			if !tc.refuse {
				h.sess = aliceSession()
			}
			f, dec := newMCPGuardFilter(t, h)
			f.config.EnableAPIKey = true
			f.config.EnableBearerToken = true
			f.config.ExcludePaths = []string{"/public/"}
			headers := map[string]string{":path": tc.path, ":method": "GET"}
			for k, v := range tc.headers {
				headers[k] = v
			}
			hdr := &capturingHeaderMap{headers: headers}

			if result := decodeAndWait(t, f, hdr, dec); result != tc.wantResult || dec.statusCode != tc.wantStatus {
				t.Fatalf("DecodeHeaders = %v (status %d), want %v (status %d)", result, dec.statusCode, tc.wantResult, tc.wantStatus)
			}
			if len(h.exchanged) != 0 {
				t.Errorf("exchanged = %q, want no exchange", h.exchanged)
			}
			if !reflect.DeepEqual(h.validated, tc.wantValidated) {
				t.Errorf("validated = %q, want %q", h.validated, tc.wantValidated)
			}
			for name, want := range tc.headers {
				if got := hdr.headers[name]; got != want {
					t.Errorf("%s = %q, want it forwarded unchanged (%q)", name, got, want)
				}
			}
			if got := hdr.headers[":path"]; got != tc.path {
				t.Errorf(":path = %q, want %q", got, tc.path)
			}
		})
	}
}
