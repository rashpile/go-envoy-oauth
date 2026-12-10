package filter

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/envoyproxy/envoy/contrib/golang/common/go/api"
	"github.com/rashpile/go-envoy-oauth/plugin/oauth"
	"go.uber.org/zap"
)

// getOfflineTokenHandler resolves an OfflineTokenHandler from the provider registry.
// The offline token handler is created on-demand from the resolved OAuthHandler.
func (f *Filter) getOfflineTokenHandler() (*oauth.OfflineTokenHandler, error) {
	handler, err := f.getProviderHandler()
	if err != nil {
		return nil, fmt.Errorf("failed to resolve provider handler: %w", err)
	}
	oauthHandlerImpl, ok := handler.(*oauth.OAuthHandlerImpl)
	if !ok {
		return nil, fmt.Errorf("provider handler unavailable (type: %T)", handler)
	}
	offlineHandler, err := oauth.NewOfflineTokenHandler(oauthHandlerImpl, f.logger)
	if err != nil {
		return nil, fmt.Errorf("failed to create offline token handler: %w", err)
	}
	return offlineHandler, nil
}

// handleOfflineConsent displays the consent page for API key generation
func (f *Filter) handleOfflineConsent(header api.RequestHeaderMap) api.StatusType {
	// Check if API key feature is enabled
	if !f.config.EnableAPIKey {
		return f.handleAuthFailure(404, "API key generation feature is disabled")
	}

	offlineHandler, err := f.getOfflineTokenHandler()
	if err != nil {
		f.logger.Error("Failed to get offline token handler for consent", zap.Error(err))
		return f.errorHandler.HandleIDPUnavailable()
	}

	statusCode, body, headers := offlineHandler.HandleConsentPage(header)
	return f.recordAndSendLocalReply(statusCode, body, headers, 0, "")
}

// handleOfflineRedirect initiates OAuth flow for API key generation
func (f *Filter) handleOfflineRedirect(header api.RequestHeaderMap) api.StatusType {
	// Check if API key feature is enabled
	if !f.config.EnableAPIKey {
		return f.handleAuthFailure(404, "API key generation feature is disabled")
	}

	offlineHandler, err := f.getOfflineTokenHandler()
	if err != nil {
		f.logger.Error("Failed to get offline token handler for redirect", zap.Error(err))
		return f.errorHandler.HandleIDPUnavailable()
	}

	statusCode, body, headers := offlineHandler.HandleOfflineAuthRedirect(header)
	if statusCode == http.StatusFound && !f.attachOfflineStateCookie(headers) {
		return f.handleAuthFailure(500, "Internal Server Error: OAuth state could not be bound to the browser")
	}
	return f.recordAndSendLocalReply(statusCode, body, headers, 0, "")
}

// attachOfflineStateCookie turns the binding secret returned by the offline
// handler into the state cookie on the redirect response and removes the
// internal header. It reports false if the redirect has no state or secret.
func (f *Filter) attachOfflineStateCookie(headers map[string][]string) bool {
	var state, bindingSecret string
	if locs := headers["Location"]; len(locs) > 0 {
		state = stateFromAuthURL(locs[0])
	}
	if secrets := headers[oauth.StateBindingHeader]; len(secrets) > 0 {
		bindingSecret = secrets[0]
	}
	delete(headers, oauth.StateBindingHeader)
	if state == "" || bindingSecret == "" {
		return false
	}
	headers["Set-Cookie"] = append(headers["Set-Cookie"], f.stateSetCookie(state, bindingSecret, offlineCallback, stateCookieMaxAge))
	// Like handleRedirect: a stored copy of this redirect would replay its one-time state.
	headers["Cache-Control"] = []string{"no-store"}
	return true
}

// offlineStateBound reports whether the offline callback for state comes from
// the browser that started it.
func (f *Filter) offlineStateBound(header api.RequestHeaderMap, state string) bool {
	bindingHash := ""
	if stateSession, err := f.sessionStore.Get(state); err == nil && stateSession != nil {
		bindingHash, _ = stateSession.Claims["binding_hash"].(string)
	}
	return stateCookieMatches(header, state, bindingHash)
}

// handleOfflineCallback processes OAuth callback for API key generation
func (f *Filter) handleOfflineCallback(header api.RequestHeaderMap, path string) api.StatusType {
	// Check if API key feature is enabled
	if !f.config.EnableAPIKey {
		return f.handleAuthFailure(404, "API key generation feature is disabled")
	}

	// Extract query parameters
	query := ""
	if idx := strings.Index(path, "?"); idx != -1 {
		query = path[idx+1:]
	}

	// The API-key login must finish in the browser that started it (issue #11).
	values, _ := url.ParseQuery(query)
	state := values.Get("state")
	if !f.offlineStateBound(header, state) {
		return f.handleAuthFailure(400, "This sign-in was started in another browser. Start again from /oauth/offline.")
	}

	offlineHandler, err := f.getOfflineTokenHandler()
	if err != nil {
		f.logger.Error("Failed to get offline token handler for callback", zap.Error(err))
		return f.errorHandler.HandleIDPUnavailable()
	}

	// The code exchange calls the IdP, which may be served through this same
	// Envoy: run it off the worker thread, like handleAsyncCallback.
	clearState := f.stateSetCookie(state, "", offlineCallback, -1)
	go func() {
		defer f.callbacks.DecoderFilterCallbacks().RecoverPanic()
		statusCode, body, headers := offlineHandler.HandleOfflineCallback(header, query)
		if headers == nil {
			headers = map[string][]string{}
		}
		headers["Set-Cookie"] = append(headers["Set-Cookie"], clearState)
		f.recordAndSendLocalReply(statusCode, body, headers, 0, "")
	}()
	return api.Running
}

// isOfflineToken reports whether token is a Keycloak offline token: a JWT
// whose payload carries typ "Offline". The signature is not checked: Keycloak
// signs refresh and offline tokens with a realm secret (HS512) that is not in
// the JWKS, so the gateway cannot verify it. Keycloak validates the token when
// the gateway exchanges it for an access token.
func isOfflineToken(token string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var claims struct {
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return false
	}
	return claims.Typ == "Offline"
}

// apiKeySource names where extractAPIToken found the API key. Decisions that
// depend on the source use it instead of looking at the request again: the
// request may carry a key in several places, and only one is consumed.
type apiKeySource string

const (
	apiKeyFromBearer  apiKeySource = "authorization"
	apiKeyFromAPIKey  apiKeySource = "api-key"
	apiKeyFromXAPIKey apiKeySource = "x-api-key"
	apiKeyFromQuery   apiKeySource = "query"
)

// extractAPIToken returns the API key the gateway should exchange and where
// it found it, or "" and "" when the request carries none.
func (f *Filter) extractAPIToken(header api.RequestHeaderMap) (string, apiKeySource) {
	// An offline token in Authorization: Bearer can only be meant for the
	// gateway, so it wins over api-key and x-api-key, which may carry the
	// upstream's own key.
	if bearer := f.extractBearerToken(header); bearer != "" && isOfflineToken(bearer) {
		return bearer, apiKeyFromBearer
	}

	// Check API-KEY header
	if apiKey, _ := header.Get("api-key"); apiKey != "" {
		return apiKey, apiKeyFromAPIKey
	}

	// Also check X-API-KEY header (common variation)
	if apiKey, _ := header.Get("x-api-key"); apiKey != "" {
		return apiKey, apiKeyFromXAPIKey
	}

	// Check query parameter
	path, _ := header.Get(":path")
	if path != "" {
		// Parse query string from path
		if idx := strings.Index(path, "?"); idx > 0 {
			query := path[idx+1:]
			values, err := url.ParseQuery(query)
			if err == nil {
				if apiKey := values.Get("auth-api-key"); apiKey != "" {
					return apiKey, apiKeyFromQuery
				}
			}
		}
	}

	return "", ""
}

// scrubAPIToken removes the consumed API key from the request so the upstream
// never sees it. api-key and x-api-key are removed only when they hold token:
// the other header may carry the upstream's own key. authorization needs no
// scrub, it is overwritten with the access token.
func (f *Filter) scrubAPIToken(header api.RequestHeaderMap, token string) {
	for _, name := range []string{"api-key", "x-api-key"} {
		if value, _ := header.Get(name); value == token {
			header.Del(name)
		}
	}
	path, _ := header.Get(":path")
	if clean := removeRawQueryParam(path, "auth-api-key", token); clean != path {
		header.Set(":path", clean)
	}
}

// removeRawQueryParam drops the query segments of path whose unescaped key is
// name and unescaped value is value. Every other byte is kept as it was:
// unlike removeQueryParam, the query is never re-encoded or reordered, so the
// result can be forwarded upstream. A segment that fails to unescape is kept.
func removeRawQueryParam(path, name, value string) string {
	idx := strings.Index(path, "?")
	if idx < 0 {
		return path
	}
	segments := strings.Split(path[idx+1:], "&")
	kept := segments[:0]
	for _, segment := range segments {
		rawKey, rawValue, _ := strings.Cut(segment, "=")
		key, keyErr := url.QueryUnescape(rawKey)
		val, valErr := url.QueryUnescape(rawValue)
		if keyErr == nil && valErr == nil && key == name && val == value {
			continue
		}
		kept = append(kept, segment)
	}
	if len(kept) == 0 {
		return path[:idx]
	}
	return path[:idx+1] + strings.Join(kept, "&")
}
