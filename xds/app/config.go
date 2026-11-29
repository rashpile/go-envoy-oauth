package main

import (
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// validProviderName matches provider names: alphanumeric start, followed by alphanumeric or hyphens
var validProviderName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9-]*$`)

// ProviderConfig holds OAuth 2.0/OIDC provider credentials and endpoints.
// Multiple providers can be configured to support multi-tenant or multi-IDP deployments.
type ProviderConfig struct {
	IssuerURL    string   `yaml:"issuer_url"`
	ClientID     string   `yaml:"client_id"`
	ClientSecret string   `yaml:"client_secret"`
	RedirectURL  string   `yaml:"redirect_url,omitempty"`
	Scopes       []string `yaml:"scopes,omitempty"`
	AllowedUsers []string `yaml:"allowed_users,omitempty"` // Provider-scoped OR-grant (matched against preferred_username, case-insensitive)
}

type GatewayConfig struct {
	Plugin          PluginConfig              `yaml:"plugin"`
	OAuth           OAuthConfig               `yaml:"oauth"`
	Providers       map[string]ProviderConfig `yaml:"providers,omitempty"`
	DefaultProvider string                    `yaml:"default_provider,omitempty"`
	Clients         []ClientConfig            `yaml:"clients"`
	Template        string                    `yaml:"template,omitempty"` // Path to template config file
	Listener        ListenerConfig            `yaml:"listener,omitempty"`
	SSL             SSLConfig                 `yaml:"ssl,omitempty"` // SSL/TLS configuration for listener
}

type PluginConfig struct {
	LibraryPath string `yaml:"library_path"`
}

type OAuthConfig struct {
	IssuerURL         string   `yaml:"issuer_url"`
	ClientID          string   `yaml:"client_id"`
	ClientSecret      string   `yaml:"client_secret"`
	RedirectURL       string   `yaml:"redirect_url"`
	Scopes            []string `yaml:"scopes,omitempty"`
	EnableAPIKey      bool     `yaml:"enable_api_key,omitempty"`
	EnableBearerToken bool     `yaml:"enable_bearer_token,omitempty"`
	SessionCookieName string   `yaml:"session_cookie_name,omitempty"`
	SessionMaxAge     int      `yaml:"session_max_age,omitempty"`
	SessionPath       string   `yaml:"session_path,omitempty"`
	SessionDomain     string   `yaml:"session_domain,omitempty"`
	SessionSecure     bool     `yaml:"session_secure,omitempty"`
	SessionHTTPOnly   bool     `yaml:"session_http_only,omitempty"`
	SessionSameSite   string   `yaml:"session_same_site,omitempty"`
}

type ListenerConfig struct {
	Address string `yaml:"address,omitempty"`
	Port    uint32 `yaml:"port,omitempty"`     // HTTP listener port
	TLSPort uint32 `yaml:"tls_port,omitempty"` // HTTPS listener port
	TLS     bool   `yaml:"tls,omitempty"`      // Deprecated: Enable TLS on listener (use tls_port instead)
	// KeepEncodedSlashes passes %2F/%5C and "//" through unchanged instead of
	// unescaping/merging them. Only for backends that need encoded slashes;
	// route selection (and with it cluster exclude/allowed_users) then sees
	// the raw path.
	KeepEncodedSlashes bool `yaml:"keep_encoded_slashes,omitempty"`
}

type SSLConfig struct {
	Enabled     bool   `yaml:"enabled,omitempty"`      // Enable SSL certificate management
	Staging     bool   `yaml:"staging,omitempty"`      // Use Let's Encrypt staging
	ACMEEmail   string `yaml:"acme_email,omitempty"`   // Email for ACME account
	HTTPPort    uint32 `yaml:"http_port,omitempty"`    // Port for HTTP-01 challenge
	StoragePath string `yaml:"storage_path,omitempty"` // Certificate storage path
}

type ClientConfig struct {
	ID string `yaml:"id"`
	// Description is operator-only metadata (not propagated to Envoy or filter).
	Description           string     `yaml:"description,omitempty"`
	Domain                string     `yaml:"domain,omitempty"`
	HostRewrite           string     `yaml:"host_rewrite,omitempty"`
	Address               string     `yaml:"address"`
	Port                  uint32     `yaml:"port"`
	SSL                   bool       `yaml:"ssl"`           // Upstream uses SSL/TLS
	TLS                   bool       `yaml:"tls,omitempty"` // Request certificate for this domain
	Exclude               bool       `yaml:"exclude"`
	Enabled               *bool      `yaml:"enabled,omitempty"` // Default: true. Set to false to skip this client at xDS generation.
	Prefix                string     `yaml:"prefix"`
	PrefixRewrite         string     `yaml:"prefix_rewrite,omitempty"`
	ExcludePaths          []string   `yaml:"exclude_paths,omitempty"`
	UpstreamOAuthPaths    []string   `yaml:"upstream_oauth_paths,omitempty"`    // Exact /oauth/ paths served by this client's upstream, not the gateway
	WebSocketExcludePaths []string   `yaml:"websocket_exclude_paths,omitempty"` // WebSocket paths that skip auth
	SsoInjection          bool       `yaml:"sso_injection,omitempty"`
	SsoAppURL             string     `yaml:"sso_appurl,omitempty"`
	SsoAppName            string     `yaml:"sso_appname,omitempty"`
	AddToken              bool       `yaml:"add_token,omitempty"`
	ClusterIdleTimeout    string     `yaml:"cluster_idle_timeout,omitempty"`
	RouteTimeout          string     `yaml:"route_timeout,omitempty"`
	AllowedUsers          []string   `yaml:"allowed_users,omitempty"` // Per-client allowed users
	Provider              string     `yaml:"provider,omitempty"`      // Named provider reference; empty means use default_provider
	MCP                   *MCPConfig `yaml:"mcp,omitempty"`           // OAuth protected resource (RFC 9728) on this client

	// RequestHeaders are added to every request Envoy forwards to this
	// client's upstream, replacing an inbound header of the same name.
	RequestHeaders map[string]string `yaml:"request_headers,omitempty"`
}

// MCPConfig marks a client path as an OAuth protected resource: the filter
// serves RFC 9728 metadata and accepts only bearer tokens whose aud contains
// Resource on Path (issue #7). Mirrors the filter-side MCPConfig; the two
// modules do not import each other.
type MCPConfig struct {
	Path     string `yaml:"path"`
	Resource string `yaml:"resource"`
	// Scopes tell MCP clients what to request; the filter does not check them.
	Scopes []string `yaml:"scopes,omitempty"`
}

// isScopeToken reports whether s is an RFC 6749 scope-token:
// 1*( %x21 / %x23-5B / %x5D-7E ). Mirrors the filter-side check.
func isScopeToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// domainsCoverHost reports whether host is routed by one of the entries of a
// comma-separated client domain list, as MakeRoutes splits it. Ports are
// ignored; "*" and "*.suffix" match like Envoy virtual host domains.
func domainsCoverHost(domainList, host string) bool {
	host = strings.ToLower(host)
	for _, entry := range strings.Split(domainList, ",") {
		entry = strings.ToLower(strings.TrimSpace(entry))
		if h, _, err := net.SplitHostPort(entry); err == nil {
			entry = h
		}
		switch {
		case entry == "*" || entry == host:
			return true
		case strings.HasPrefix(entry, "*.") && strings.HasSuffix(host, entry[1:]):
			return true
		}
	}
	return false
}

// isNonCanonicalPath mirrors the filter's hasAmbiguousSegments for decoded
// paths: "//", ";", "\\" or a "." / ".." segment.
func isNonCanonicalPath(p string) bool {
	if strings.Contains(p, "//") || strings.ContainsAny(p, `\;`) {
		return true
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// validateClientMCP checks a client's mcp block. The metadata endpoint lives
// at /.well-known/oauth-protected-resource<path>, which reaches this client's
// cluster only when the client owns the whole domain (prefix "/").
func validateClientMCP(client ClientConfig) error {
	mcp := client.MCP
	if mcp == nil {
		return nil
	}
	if client.Exclude {
		return fmt.Errorf("client %q: mcp cannot be combined with exclude", client.ID)
	}
	if client.Prefix != "/" {
		return fmt.Errorf("client %q: mcp requires prefix \"/\" so the metadata endpoint routes to this client", client.ID)
	}

	u, err := url.Parse(mcp.Resource)
	if err != nil {
		return fmt.Errorf("client %q: mcp.resource %q: %v", client.ID, mcp.Resource, err)
	}
	if u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("client %q: mcp.resource %q must be an absolute https URL", client.ID, mcp.Resource)
	}
	if u.Path == "" || u.Path == "/" {
		return fmt.Errorf("client %q: mcp.resource %q must have a path", client.ID, mcp.Resource)
	}
	if u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return fmt.Errorf("client %q: mcp.resource %q must not have a query or fragment", client.ID, mcp.Resource)
	}
	// The filter compares raw request paths with mcp.path, so a path that
	// needs percent-encoding would never match and the guard would not apply.
	if u.EscapedPath() != u.Path {
		return fmt.Errorf("client %q: mcp.resource %q path must not need percent-encoding", client.ID, mcp.Resource)
	}
	// The listener normalizes "//" and dot-segments before the filter runs and
	// the filter refuses ";" paths, so such a resource path could never be served.
	if isNonCanonicalPath(u.Path) {
		return fmt.Errorf("client %q: mcp.resource %q path must not contain //, ;, \\ or dot-segments", client.ID, mcp.Resource)
	}
	if client.Domain != "" && !domainsCoverHost(client.Domain, u.Hostname()) {
		return fmt.Errorf("client %q: mcp.resource host %q is not one of domain %q", client.ID, u.Hostname(), client.Domain)
	}

	seen := make(map[string]bool, len(mcp.Scopes))
	for _, scope := range mcp.Scopes {
		if !isScopeToken(scope) {
			return fmt.Errorf("client %q: mcp.scopes entry %q is not a valid OAuth scope", client.ID, scope)
		}
		if seen[scope] {
			return fmt.Errorf("client %q: mcp.scopes lists %q twice", client.ID, scope)
		}
		seen[scope] = true
	}

	path := strings.TrimRight(mcp.Path, "/")
	if !strings.HasPrefix(path, "/") {
		return fmt.Errorf("client %q: mcp.path %q must be an absolute path other than /", client.ID, mcp.Path)
	}
	if path != strings.TrimRight(u.Path, "/") {
		return fmt.Errorf("client %q: mcp.path %q must equal the path of mcp.resource %q", client.ID, mcp.Path, mcp.Resource)
	}
	return nil
}

// validateClientUpstreamOAuthPaths checks a client's upstream_oauth_paths.
// Requests under /oauth/ reach this client's cluster only when the client owns
// the whole domain (prefix "/"). Only the shape is checked here; the filter's
// config parser rejects the gateway's own /oauth/ endpoints, so a typo fails
// here instead of NACKing the listener update in Envoy.
func validateClientUpstreamOAuthPaths(client ClientConfig) error {
	if len(client.UpstreamOAuthPaths) == 0 {
		return nil
	}
	if client.Prefix != "/" {
		return fmt.Errorf("client %q: upstream_oauth_paths requires prefix \"/\" so /oauth/ requests route to this client", client.ID)
	}
	seen := make(map[string]bool, len(client.UpstreamOAuthPaths))
	for _, path := range client.UpstreamOAuthPaths {
		switch {
		case !strings.HasPrefix(path, "/oauth/") || path == "/oauth/":
			return fmt.Errorf("client %q: upstream_oauth_paths entry %q must be a path under /oauth/", client.ID, path)
		case strings.ContainsAny(path, "?#%"):
			return fmt.Errorf("client %q: upstream_oauth_paths entry %q must not contain ?, # or %%", client.ID, path)
		case isNonCanonicalPath(path):
			return fmt.Errorf("client %q: upstream_oauth_paths entry %q must not contain //, ;, \\ or dot-segments", client.ID, path)
		case seen[path]:
			return fmt.Errorf("client %q: upstream_oauth_paths lists %q twice", client.ID, path)
		}
		seen[path] = true
	}
	return nil
}

// identityHeaderNames (lowercase) are the headers the OAuth filter sets on
// authenticated requests: the names createHTTPConnectionManager configures
// plus the filter defaults X-User-Username and X-Auth-Provider, all in the
// filter's default remove_headers. A configured value would replace the
// identity the filter vouches for.
var identityHeaderNames = map[string]struct{}{
	strings.ToLower(userIDHeaderName):       {},
	strings.ToLower(userEmailHeaderName):    {},
	strings.ToLower(userUsernameHeaderName): {},
	"x-user-username":                       {},
	strings.ToLower(authProviderHeaderName): {},
}

// hopByHopHeaderNames are framing and hop-by-hop headers. Overwriting them on
// every request breaks WebSocket upgrades or desyncs pooled HTTP/1.1
// upstream connections.
var hopByHopHeaderNames = map[string]struct{}{
	"content-length":    {},
	"transfer-encoding": {},
	"connection":        {},
	"upgrade":           {},
	"te":                {},
	"keep-alive":        {},
	"proxy-connection":  {},
}

// isHeaderToken reports whether s is an RFC 7230 token (1*tchar): letters,
// digits and !#$%&'*+-.^_`|~.
func isHeaderToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// validateClientRequestHeaders checks a client's request_headers: names Envoy
// may set and that do not clash with what the gateway sets itself, and values
// that are non-empty and free of control characters. Errors name the header
// but never print its value, which is often a secret.
func validateClientRequestHeaders(client ClientConfig) error {
	if len(client.RequestHeaders) == 0 {
		return nil
	}
	// Sorted so duplicates and the reported error are deterministic.
	names := make([]string, 0, len(client.RequestHeaders))
	for name := range client.RequestHeaders {
		names = append(names, name)
	}
	sort.Strings(names)

	seen := make(map[string]string, len(names))
	for _, name := range names {
		lower := strings.ToLower(name)
		if strings.HasPrefix(name, ":") {
			return fmt.Errorf("client %q: request_headers %q: pseudo-headers cannot be set", client.ID, name)
		}
		if !isHeaderToken(name) {
			return fmt.Errorf("client %q: request_headers %q is not a valid header name", client.ID, name)
		}
		if lower == "host" {
			return fmt.Errorf("client %q: request_headers %q cannot be set, use host_rewrite", client.ID, name)
		}
		if _, ok := identityHeaderNames[lower]; ok {
			return fmt.Errorf("client %q: request_headers %q is an identity header set by the OAuth filter", client.ID, name)
		}
		if _, ok := hopByHopHeaderNames[lower]; ok {
			return fmt.Errorf("client %q: request_headers %q is a framing or hop-by-hop header", client.ID, name)
		}
		if lower == "authorization" && client.AddToken {
			return fmt.Errorf("client %q: request_headers %q conflicts with add_token, which also sets Authorization", client.ID, name)
		}
		if prev, ok := seen[lower]; ok {
			return fmt.Errorf("client %q: request_headers %q and %q name the same header", client.ID, prev, name)
		}
		seen[lower] = name

		value := client.RequestHeaders[name]
		if value == "" {
			return fmt.Errorf("client %q: request_headers %q has an empty value", client.ID, name)
		}
		for i := 0; i < len(value); i++ {
			if c := value[i]; (c < 0x20 && c != '\t') || c == 0x7f {
				return fmt.Errorf("client %q: request_headers %q value contains a control character", client.ID, name)
			}
		}
	}
	return nil
}

// checkRequestHeaderEnv fails when a request_headers value of an enabled
// client references an environment variable that is unset or empty, so the
// upstream never gets "Bearer " without the secret. LoadConfig expands
// variables over the whole file before parsing, which loses the references,
// so this parses the raw file a second time and matches its clients to
// cfg.Clients by index. Configs without request_headers skip the check.
func checkRequestHeaderEnv(raw []byte, cfg *GatewayConfig) error {
	used := false
	for _, client := range cfg.Clients {
		if client.IsEnabled() && len(client.RequestHeaders) > 0 {
			used = true
			break
		}
	}
	if !used {
		return nil
	}

	var rawConfig struct {
		Clients []struct {
			RequestHeaders map[string]string `yaml:"request_headers"`
		} `yaml:"clients"`
	}
	if err := yaml.Unmarshal(raw, &rawConfig); err != nil {
		return fmt.Errorf("failed to parse config before variable expansion (quote values that contain ${VAR} inside { } or [ ]): %w", err)
	}

	for i, rawClient := range rawConfig.Clients {
		if i >= len(cfg.Clients) {
			break
		}
		// Read from the expanded config, so a raw "enabled: ${X}" works.
		if !cfg.Clients[i].IsEnabled() {
			continue
		}
		// Sorted so the reported error is deterministic.
		names := make([]string, 0, len(rawClient.RequestHeaders))
		for name := range rawClient.RequestHeaders {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			missing := ""
			os.Expand(rawClient.RequestHeaders[name], func(variable string) string {
				if missing == "" && os.Getenv(variable) == "" {
					missing = variable
				}
				return ""
			})
			if missing != "" {
				return fmt.Errorf("client %q: request_headers %q references %s, which is unset or empty", cfg.Clients[i].ID, name, missing)
			}
		}
	}
	return nil
}

// IsEnabled reports whether this client should be served by Envoy.
// A nil Enabled pointer (field absent in YAML) is treated as enabled.
// IsEnabled is independent of Exclude: Exclude bypasses authentication for a
// still-routed cluster, while !IsEnabled() skips the client entirely at xDS
// generation (no cluster, no route, no per-cluster filter config).
func (c ClientConfig) IsEnabled() bool {
	return c.Enabled == nil || *c.Enabled
}

// normalizeProviders ensures the providers map is populated.
// For legacy configs (no providers map), it builds a "default" provider from the oauth.* fields.
// For configs that already have a providers map, it warns if legacy env vars are also set.
func normalizeProviders(config *GatewayConfig) error {
	if len(config.Providers) == 0 {
		// Legacy config path: build providers map from oauth.* fields
		if config.OAuth.IssuerURL == "" || config.OAuth.ClientID == "" || config.OAuth.ClientSecret == "" {
			return fmt.Errorf("legacy 'oauth' block requires issuer_url, client_id, and client_secret when no 'providers' map is set")
		}
		config.Providers = map[string]ProviderConfig{
			"default": {
				IssuerURL:    config.OAuth.IssuerURL,
				ClientID:     config.OAuth.ClientID,
				ClientSecret: config.OAuth.ClientSecret,
				RedirectURL:  config.OAuth.RedirectURL,
				Scopes:       config.OAuth.Scopes,
			},
		}
		config.DefaultProvider = "default"
		return nil
	}

	// Named providers map is set — warn if legacy env vars are also present
	if os.Getenv("OAUTH_ISSUERURL") != "" || os.Getenv("OAUTH_CLIENTID") != "" || os.Getenv("OAUTH_CLIENTSECRET") != "" {
		log.Printf("WARNING: environment variables OAUTH_ISSUERURL/OAUTH_CLIENTID/OAUTH_CLIENTSECRET are ignored when 'providers' map is configured (per D-11)")
	}
	return nil
}

// validateProviders checks all provider registry rules:
// - Provider names must be alphanumeric with optional hyphens, not starting with hyphen
// - Each provider must have issuer_url, client_id, client_secret
// - default_provider must reference a defined provider
// - Each client's provider field (if non-empty) must reference a defined provider
// - No two providers may share the same issuer_url + client_id combination
func validateProviders(config *GatewayConfig) error {
	// Validate provider names and required fields
	seen := make(map[string]string) // "issuerURL|clientID" -> provider name
	for name, p := range config.Providers {
		if !validProviderName.MatchString(name) {
			return fmt.Errorf("provider name %q is invalid: must be alphanumeric with hyphens, no leading hyphen", name)
		}
		if p.IssuerURL == "" {
			return fmt.Errorf("provider %q: issuer_url is required", name)
		}
		if p.ClientID == "" {
			return fmt.Errorf("provider %q: client_id is required", name)
		}
		if p.ClientSecret == "" {
			return fmt.Errorf("provider %q: client_secret is required", name)
		}
		key := p.IssuerURL + "|" + p.ClientID
		if existingName, ok := seen[key]; ok {
			return fmt.Errorf("providers %q and %q have duplicate issuer_url/client_id combination", existingName, name)
		}
		seen[key] = name
	}

	// Validate default_provider references a defined provider
	if config.DefaultProvider != "" {
		if _, ok := config.Providers[config.DefaultProvider]; !ok {
			return fmt.Errorf("default_provider %q does not reference a defined provider", config.DefaultProvider)
		}
	}

	// Validate per-client provider references (skip excluded clients — they don't participate in OAuth;
	// also skip disabled clients — they are filtered out at xDS generation time and never reach the filter).
	for _, client := range config.Clients {
		// Excluded clients bypass auth; disabled clients never reach the filter.
		if client.Exclude || !client.IsEnabled() {
			continue
		}
		if client.Provider != "" {
			if _, ok := config.Providers[client.Provider]; !ok {
				return fmt.Errorf("client %q references undefined provider %q", client.ID, client.Provider)
			}
		} else if config.DefaultProvider == "" {
			return fmt.Errorf("client %q has no provider and no default_provider is set", client.ID)
		}
	}

	return nil
}

// overrideFromEnv overrides configuration values from environment variables
func overrideFromEnv(config *GatewayConfig) {
	// Plugin config overrides
	if val := os.Getenv("PLUGIN_LIBRARYPATH"); val != "" {
		config.Plugin.LibraryPath = val
	}

	// OAuth config overrides
	if val := os.Getenv("OAUTH_ISSUERURL"); val != "" {
		config.OAuth.IssuerURL = val
	}
	if val := os.Getenv("OAUTH_CLIENTID"); val != "" {
		config.OAuth.ClientID = val
	}
	if val := os.Getenv("OAUTH_CLIENTSECRET"); val != "" {
		config.OAuth.ClientSecret = val
	}
	if val := os.Getenv("OAUTH_REDIRECTURL"); val != "" {
		config.OAuth.RedirectURL = val
	}
	if val := os.Getenv("OAUTH_SCOPES"); val != "" {
		config.OAuth.Scopes = strings.Split(val, ",")
	}
	if val := os.Getenv("OAUTH_ENABLE_API_KEY"); val != "" {
		config.OAuth.EnableAPIKey = val == "true" || val == "1"
	}
	if val := os.Getenv("OAUTH_ENABLE_BEARER_TOKEN"); val != "" {
		config.OAuth.EnableBearerToken = val == "true" || val == "1"
	}
	if val := os.Getenv("OAUTH_SESSION_COOKIE_NAME"); val != "" {
		config.OAuth.SessionCookieName = val
	}
	if val := os.Getenv("OAUTH_SESSION_MAX_AGE"); val != "" {
		if maxAge, err := strconv.Atoi(val); err == nil {
			config.OAuth.SessionMaxAge = maxAge
		}
	}
	if val := os.Getenv("OAUTH_SESSION_PATH"); val != "" {
		config.OAuth.SessionPath = val
	}
	if val := os.Getenv("OAUTH_SESSION_DOMAIN"); val != "" {
		config.OAuth.SessionDomain = val
	}
	if val := os.Getenv("OAUTH_SESSION_SECURE"); val != "" {
		config.OAuth.SessionSecure = val == "true" || val == "1"
	}
	if val := os.Getenv("OAUTH_SESSION_HTTP_ONLY"); val != "" {
		config.OAuth.SessionHTTPOnly = val == "true" || val == "1"
	}
	if val := os.Getenv("OAUTH_SESSION_SAME_SITE"); val != "" {
		config.OAuth.SessionSameSite = val
	}

	// Listener config overrides
	if val := os.Getenv("LISTENER_ADDRESS"); val != "" {
		config.Listener.Address = val
	}
	if val := os.Getenv("LISTENER_PORT"); val != "" {
		if port, err := strconv.ParseUint(val, 10, 32); err == nil {
			config.Listener.Port = uint32(port)
		}
	}
	if val := os.Getenv("LISTENER_TLS_PORT"); val != "" {
		if port, err := strconv.ParseUint(val, 10, 32); err == nil {
			config.Listener.TLSPort = uint32(port)
		}
	}
	if val := os.Getenv("LISTENER_TLS"); val != "" {
		config.Listener.TLS = val == "true" || val == "1"
	}

	// SSL config overrides
	if val := os.Getenv("SSL_ENABLE"); val != "" {
		config.SSL.Enabled = val == "true" || val == "1"
	}
	if val := os.Getenv("SSL_STAGING"); val != "" {
		config.SSL.Staging = val == "true" || val == "1"
	}
	if val := os.Getenv("SSL_ACME_EMAIL"); val != "" {
		config.SSL.ACMEEmail = val
	}
	if val := os.Getenv("CERT_HTTP_PORT"); val != "" {
		if port, err := strconv.ParseUint(val, 10, 32); err == nil {
			config.SSL.HTTPPort = uint32(port)
		}
	}
	if val := os.Getenv("XDG_DATA_HOME"); val != "" {
		config.SSL.StoragePath = val
	}
}

// reservedClusterNames are static clusters in the Envoy bootstrap
// (xds/envoy-xds.yaml). A client with the same ID would not override them:
// Envoy keeps the static cluster and routes the client's traffic to it.
var reservedClusterNames = map[string]struct{}{
	"xds_cluster":          {},
	"envoy_admin_loopback": {},
}

func LoadConfig(path string) (*GatewayConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	var config GatewayConfig

	// Set defaults BEFORE unmarshaling to handle missing fields
	config.OAuth.EnableBearerToken = true // Default to true
	config.OAuth.SessionSecure = true     // Default to true
	config.OAuth.SessionHTTPOnly = true   // Default to true

	if err := yaml.Unmarshal([]byte(os.ExpandEnv(string(data))), &config); err != nil {
		return nil, fmt.Errorf("failed to parse config: %w", err)
	}

	// Override from environment variables
	overrideFromEnv(&config)

	// Normalize legacy config to providers map
	if err := normalizeProviders(&config); err != nil {
		return nil, err
	}
	// Validate provider registry
	if err := validateProviders(&config); err != nil {
		return nil, err
	}

	// Set defaults for session configuration
	if config.Plugin.LibraryPath == "" {
		config.Plugin.LibraryPath = "/app/go-envoy-oauth.so"
	}

	if config.Listener.Address == "" {
		config.Listener.Address = "0.0.0.0"
	}
	if config.Listener.Port == 0 {
		config.Listener.Port = 8080
	}
	// Set TLS port default when SSL is enabled or legacy TLS flag is set
	if config.Listener.TLSPort == 0 && (config.SSL.Enabled || config.Listener.TLS) {
		config.Listener.TLSPort = 8443
	}

	if config.OAuth.RedirectURL == "" {
		config.OAuth.RedirectURL = "/oauth/callback"
	}

	if config.OAuth.Scopes == nil {
		config.OAuth.Scopes = []string{"openid", "profile", "email"}
	}

	// Set session configuration defaults
	if config.OAuth.SessionCookieName == "" {
		config.OAuth.SessionCookieName = "session"
	}
	if config.OAuth.SessionMaxAge == 0 {
		config.OAuth.SessionMaxAge = 86400 // 24 hours
	}
	if config.OAuth.SessionPath == "" {
		config.OAuth.SessionPath = "/"
	}
	// SessionDomain defaults to empty (will be determined from request headers)
	// SessionSecure defaults to true (already set above)
	// SessionHTTPOnly defaults to true (already set above)
	if config.OAuth.SessionSameSite == "" {
		config.OAuth.SessionSameSite = "Lax"
	}

	// Defaults run for all clients (including disabled) so flipping `enabled: true` needs no further edits.
	for i := range config.Clients {
		if config.Clients[i].Port == 0 {
			config.Clients[i].Port = 8080
		}
		if config.Clients[i].Prefix == "" {
			config.Clients[i].Prefix = "/"
		}
	}

	// Before the per-client checks, so an unset variable is reported as such
	// rather than as an empty request_headers value.
	if err := checkRequestHeaderEnv(data, &config); err != nil {
		return nil, err
	}

	// Provider-level validation is handled by validateProviders above.
	// Validate per-client required fields. Disabled clients are skipped so operators
	// may keep partially-populated historical entries in YAML for rollback.
	for _, client := range config.Clients {
		if !client.IsEnabled() {
			continue
		}
		if client.ID == "" {
			return nil, fmt.Errorf("client.id is required")
		}
		if _, reserved := reservedClusterNames[client.ID]; reserved {
			return nil, fmt.Errorf("client.id %q is reserved for a static Envoy cluster", client.ID)
		}
		if client.Address == "" {
			return nil, fmt.Errorf("client.address is required for client %s", client.ID)
		}
		if err := validateClientMCP(client); err != nil {
			return nil, err
		}
		if err := validateClientUpstreamOAuthPaths(client); err != nil {
			return nil, err
		}
		if err := validateClientRequestHeaders(client); err != nil {
			return nil, err
		}
	}

	return &config, nil
}
