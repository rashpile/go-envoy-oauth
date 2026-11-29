package main

import (
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	xdstype "github.com/cncf/xds/go/xds/type/v3"
	golang "github.com/envoyproxy/go-control-plane/contrib/envoy/extensions/filters/http/golang/v3alpha"
	cluster "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	endpoint "github.com/envoyproxy/go-control-plane/envoy/config/endpoint/v3"
	listener "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	route "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	router "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/router/v3"
	hcm "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	tls "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	http "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
	matcher "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"

	"github.com/envoyproxy/go-control-plane/pkg/cache/types"
	"github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"github.com/envoyproxy/go-control-plane/pkg/wellknown"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const (
	HTTPListenerName  = "http_listener"
	HTTPSListenerName = "https_listener"
	RouteConfig       = "local_route"
)

func MakeListener(config *GatewayConfig) ([]types.Resource, error) {
	var listeners []types.Resource

	// Create shared HTTP connection manager (used by both HTTP and HTTPS listeners)
	managerAny, err := createHTTPConnectionManager(config)
	if err != nil {
		return nil, err
	}

	// Determine which listeners to create based on configuration
	createHTTPListener := true
	createHTTPSListener := config.SSL.Enabled || config.Listener.TLS

	// Backward compatibility: if TLS flag is set but TLSPort is not configured,
	// create only HTTPS listener on the configured port
	if config.Listener.TLS && config.Listener.TLSPort == 0 {
		createHTTPListener = false
		createHTTPSListener = true
	}

	// Create HTTP listener
	if createHTTPListener {
		httpListener := &listener.Listener{
			Name: HTTPListenerName,
			Address: &core.Address{
				Address: &core.Address_SocketAddress{
					SocketAddress: &core.SocketAddress{
						Address: config.Listener.Address,
						PortSpecifier: &core.SocketAddress_PortValue{
							PortValue: config.Listener.Port,
						},
					},
				},
			},
			FilterChains: []*listener.FilterChain{
				{
					Filters: []*listener.Filter{
						{
							Name: wellknown.HTTPConnectionManager,
							ConfigType: &listener.Filter_TypedConfig{
								TypedConfig: managerAny,
							},
						},
					},
				},
			},
		}
		listeners = append(listeners, httpListener)
		log.Printf("HTTP listener configured on %s:%d", config.Listener.Address, config.Listener.Port)
	}

	// Create HTTPS listener with TLS
	if createHTTPSListener {
		// Determine port for HTTPS listener
		httpsPort := config.Listener.TLSPort
		if httpsPort == 0 {
			// Backward compatibility: use main port if TLSPort not set
			httpsPort = config.Listener.Port
		}

		// Create filter chain with TLS
		httpsFilterChain, err := createTLSFilterChain(config, managerAny)
		if err != nil {
			return nil, err
		}

		httpsListener := &listener.Listener{
			Name: HTTPSListenerName,
			Address: &core.Address{
				Address: &core.Address_SocketAddress{
					SocketAddress: &core.SocketAddress{
						Address: config.Listener.Address,
						PortSpecifier: &core.SocketAddress_PortValue{
							PortValue: httpsPort,
						},
					},
				},
			},
			FilterChains: []*listener.FilterChain{httpsFilterChain},
		}
		listeners = append(listeners, httpsListener)
		log.Printf("HTTPS listener configured on %s:%d", config.Listener.Address, httpsPort)
	}

	return listeners, nil
}

// applyPathNormalization makes Envoy normalize the request path before route
// selection and before any filter sees it, so routes, the auth filter's path
// exclusions and the upstream agree on which path is requested (issue #8):
// dot-segments are resolved, "//" is merged, and escaped slashes are unescaped
// with a redirect. keepEncodedSlashes leaves "//" and %2F/%5C unchanged for
// backends that need them; dot-segments are still resolved.
func applyPathNormalization(m *hcm.HttpConnectionManager, keepEncodedSlashes bool) {
	m.NormalizePath = wrapperspb.Bool(true)
	if keepEncodedSlashes {
		m.MergeSlashes = false
		m.PathWithEscapedSlashesAction = hcm.HttpConnectionManager_KEEP_UNCHANGED
		return
	}
	m.MergeSlashes = true
	m.PathWithEscapedSlashesAction = hcm.HttpConnectionManager_UNESCAPE_AND_REDIRECT
}

// copyPathNormalization applies the gateway's path settings from src to a
// template HCM, so a template cannot weaken them.
func copyPathNormalization(dst, src *hcm.HttpConnectionManager) {
	dst.NormalizePath = src.NormalizePath
	dst.MergeSlashes = src.MergeSlashes
	dst.PathWithEscapedSlashesAction = src.PathWithEscapedSlashesAction
}

// Identity headers the OAuth filter sets on authenticated requests. The first
// three are the names createHTTPConnectionManager configures; the filter's
// default auth-provider header is not overridden, so its default applies
// (plugin/filter/parser.go).
const (
	userIDHeaderName       = "X-User-ID"
	userEmailHeaderName    = "X-User-Email"
	userUsernameHeaderName = "X-User"
	authProviderHeaderName = "X-Auth-Provider"
)

// createHTTPConnectionManager creates the shared HTTP connection manager configuration
func createHTTPConnectionManager(config *GatewayConfig) (*anypb.Any, error) {
	// Create golang filter configuration
	pluginConfig := map[string]interface{}{
		"issuer_url":                config.OAuth.IssuerURL,
		"client_id":                 config.OAuth.ClientID,
		"client_secret":             config.OAuth.ClientSecret,
		"redirect_url":              config.OAuth.RedirectURL,
		"enable_api_key":            config.OAuth.EnableAPIKey,
		"enable_bearer_token":       config.OAuth.EnableBearerToken,
		"session_cookie_name":       config.OAuth.SessionCookieName,
		"session_max_age":           config.OAuth.SessionMaxAge,
		"session_path":              config.OAuth.SessionPath,
		"session_domain":            config.OAuth.SessionDomain,
		"session_secure":            config.OAuth.SessionSecure,
		"session_http_only":         config.OAuth.SessionHTTPOnly,
		"session_same_site":         config.OAuth.SessionSameSite,
		"user_id_header_name":       userIDHeaderName,
		"user_email_header_name":    userEmailHeaderName,
		"user_username_header_name": userUsernameHeaderName,
	}

	// Add scopes if provided (convert []string to []interface{} for structpb)
	if len(config.OAuth.Scopes) > 0 {
		scopesInterface := make([]interface{}, len(config.OAuth.Scopes))
		for i, scope := range config.OAuth.Scopes {
			scopesInterface[i] = scope
		}
		pluginConfig["scopes"] = scopesInterface
	}

	// Add cluster-specific configurations
	clusters := make(map[string]interface{})
	for _, client := range config.Clients {
		// Skip disabled clients — they must not appear in the per-cluster
		// filter config map sent to the Go plugin.
		if !client.IsEnabled() {
			continue
		}
		clientConfig := make(map[string]interface{})
		if client.Exclude {
			clientConfig["exclude"] = true
		}
		if len(client.ExcludePaths) > 0 {
			// Convert []string to []interface{} for structpb
			excludePathsInterface := make([]interface{}, len(client.ExcludePaths))
			for i, path := range client.ExcludePaths {
				excludePathsInterface[i] = path
			}
			clientConfig["exclude_paths"] = excludePathsInterface
		}
		if len(client.UpstreamOAuthPaths) > 0 {
			upstreamOAuthPathsInterface := make([]interface{}, len(client.UpstreamOAuthPaths))
			for i, path := range client.UpstreamOAuthPaths {
				upstreamOAuthPathsInterface[i] = path
			}
			clientConfig["upstream_oauth_paths"] = upstreamOAuthPathsInterface
		}
		// Add sso_injection configuration
		// Only add if explicitly set to true (default is false)
		if client.SsoInjection {
			clientConfig["sso_injection"] = true
		}
		// Add sso_appurl if provided
		if client.SsoAppURL != "" {
			clientConfig["sso_appurl"] = client.SsoAppURL
		}
		// Add sso_appname if provided
		if client.SsoAppName != "" {
			clientConfig["sso_appname"] = client.SsoAppName
		}
		if client.AddToken {
			clientConfig["add_token"] = true
		}
		// Add websocket_exclude_paths configuration
		if len(client.WebSocketExcludePaths) > 0 {
			wsExcludePathsInterface := make([]interface{}, len(client.WebSocketExcludePaths))
			for i, path := range client.WebSocketExcludePaths {
				wsExcludePathsInterface[i] = path
			}
			clientConfig["websocket_exclude_paths"] = wsExcludePathsInterface
		}
		// Add allowed_users to cluster config
		if len(client.AllowedUsers) > 0 {
			var allowedUsersInterface []interface{}
			for _, user := range client.AllowedUsers {
				normalized := strings.TrimSpace(strings.ToLower(user))
				if normalized != "" {
					allowedUsersInterface = append(allowedUsersInterface, normalized)
				}
			}
			if len(allowedUsersInterface) > 0 {
				clientConfig["allowed_users"] = allowedUsersInterface
			}
		}
		// Resolve provider name (apply default if not set) per D-10
		providerName := client.Provider
		if providerName == "" {
			providerName = config.DefaultProvider
		}
		clientConfig["provider"] = providerName
		if client.MCP != nil {
			mcp := map[string]interface{}{
				"path":     client.MCP.Path,
				"resource": client.MCP.Resource,
			}
			if len(client.MCP.Scopes) > 0 {
				scopes := make([]interface{}, len(client.MCP.Scopes))
				for i, scope := range client.MCP.Scopes {
					scopes[i] = scope
				}
				mcp["scopes"] = scopes
			}
			clientConfig["mcp"] = mcp
		}
		clusters[client.ID] = clientConfig
	}
	pluginConfig["clusters"] = clusters

	// Serialize providers map for filter
	if len(config.Providers) > 0 {
		providers := make(map[string]interface{})
		for name, p := range config.Providers {
			providerMap := map[string]interface{}{
				"issuer_url":    p.IssuerURL,
				"client_id":     p.ClientID,
				"client_secret": p.ClientSecret,
			}
			if p.RedirectURL != "" {
				providerMap["redirect_url"] = p.RedirectURL
			}
			if len(p.Scopes) > 0 {
				scopesInterface := make([]interface{}, len(p.Scopes))
				for i, s := range p.Scopes {
					scopesInterface[i] = s
				}
				providerMap["scopes"] = scopesInterface
			}
			if len(p.AllowedUsers) > 0 {
				var allowedUsersInterface []interface{}
				for _, user := range p.AllowedUsers {
					normalized := strings.TrimSpace(strings.ToLower(user))
					if normalized != "" {
						allowedUsersInterface = append(allowedUsersInterface, normalized)
					}
				}
				if len(allowedUsersInterface) > 0 {
					providerMap["allowed_users"] = allowedUsersInterface
				}
			}
			providers[name] = providerMap
		}
		pluginConfig["providers"] = providers
		pluginConfig["default_provider"] = config.DefaultProvider
	}

	pluginConfigStruct, err := structpb.NewStruct(pluginConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to create plugin config struct: %w", err)
	}

	// Create a proper TypedStruct with the config
	typedStruct := &xdstype.TypedStruct{
		Value: pluginConfigStruct,
	}

	// Wrap in Any
	pluginConfigAny, err := anypb.New(typedStruct)
	if err != nil {
		return nil, fmt.Errorf("failed to create plugin config any: %w", err)
	}

	golangFilter := &golang.Config{
		LibraryId:    "gateway-auth",
		LibraryPath:  config.Plugin.LibraryPath,
		PluginName:   "gateway-auth",
		PluginConfig: pluginConfigAny,
	}

	golangFilterAny, err := anypb.New(golangFilter)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal golang filter: %w", err)
	}

	// Create router filter
	routerFilter, err := anypb.New(&router.Router{})
	if err != nil {
		return nil, fmt.Errorf("failed to marshal router filter: %w", err)
	}

	// Create HTTP connection manager
	manager := &hcm.HttpConnectionManager{
		StatPrefix: "ingress_http",
		RouteSpecifier: &hcm.HttpConnectionManager_Rds{
			Rds: &hcm.Rds{
				RouteConfigName: RouteConfig,
				ConfigSource: &core.ConfigSource{
					ResourceApiVersion: resource.DefaultAPIVersion,
					ConfigSourceSpecifier: &core.ConfigSource_Ads{
						Ads: &core.AggregatedConfigSource{},
					},
				},
			},
		},
		// Enable WebSocket upgrades
		UpgradeConfigs: []*hcm.HttpConnectionManager_UpgradeConfig{
			{
				UpgradeType: "websocket",
			},
		},
		HttpFilters: []*hcm.HttpFilter{
			{
				Name: "envoy.filters.http.golang",
				ConfigType: &hcm.HttpFilter_TypedConfig{
					TypedConfig: golangFilterAny,
				},
			},
			{
				Name: wellknown.Router,
				ConfigType: &hcm.HttpFilter_TypedConfig{
					TypedConfig: routerFilter,
				},
			},
		},
	}

	applyPathNormalization(manager, config.Listener.KeepEncodedSlashes)

	return anypb.New(manager)
}

// createTLSFilterChain creates a filter chain with TLS configuration
func createTLSFilterChain(config *GatewayConfig, managerAny *anypb.Any) (*listener.FilterChain, error) {
	filterChain := &listener.FilterChain{
		Filters: []*listener.Filter{
			{
				Name: wellknown.HTTPConnectionManager,
				ConfigType: &listener.Filter_TypedConfig{
					TypedConfig: managerAny,
				},
			},
		},
	}

	// Add TLS configuration if SSL is enabled
	if config.SSL.Enabled {
		// Collect domains that have TLS enabled
		var tlsDomains []string
		for _, client := range config.Clients {
			// Skip disabled clients so a disabled client with tls: true does
			// not trigger SDS certificate provisioning.
			if !client.IsEnabled() {
				continue
			}
			if client.TLS && client.Domain != "" {
				tlsDomains = append(tlsDomains, client.Domain)
			}
		}

		if len(tlsDomains) > 0 {
			// Load ALL domain certificates
			var sdsConfigs []*tls.SdsSecretConfig
			for _, domain := range tlsDomains {
				secretName := GetSecretName(domain)
				sdsConfigs = append(sdsConfigs, &tls.SdsSecretConfig{
					Name: secretName,
					SdsConfig: &core.ConfigSource{
						ResourceApiVersion: resource.DefaultAPIVersion,
						ConfigSourceSpecifier: &core.ConfigSource_Ads{
							Ads: &core.AggregatedConfigSource{},
						},
					},
				})
			}

			// Create SDS configuration with all certificates
			tlsContext := &tls.DownstreamTlsContext{
				CommonTlsContext: &tls.CommonTlsContext{
					TlsCertificateSdsSecretConfigs: sdsConfigs,
				},
			}

			tlsAny, err := anypb.New(tlsContext)
			if err != nil {
				return nil, fmt.Errorf("failed to marshal TLS context: %w", err)
			}

			filterChain.TransportSocket = &core.TransportSocket{
				Name: "envoy.transport_sockets.tls",
				ConfigType: &core.TransportSocket_TypedConfig{
					TypedConfig: tlsAny,
				},
			}

			log.Printf("TLS filter chain configured with SDS for domains: %v", tlsDomains)
		} else {
			// Use default certificate if no specific domains are configured
			tlsContext := &tls.DownstreamTlsContext{
				CommonTlsContext: &tls.CommonTlsContext{
					TlsCertificateSdsSecretConfigs: []*tls.SdsSecretConfig{
						{
							Name: "default_server_cert",
							SdsConfig: &core.ConfigSource{
								ResourceApiVersion: resource.DefaultAPIVersion,
								ConfigSourceSpecifier: &core.ConfigSource_Ads{
									Ads: &core.AggregatedConfigSource{},
								},
							},
						},
					},
				},
			}

			tlsAny, err := anypb.New(tlsContext)
			if err != nil {
				return nil, fmt.Errorf("failed to marshal TLS context: %w", err)
			}

			filterChain.TransportSocket = &core.TransportSocket{
				Name: "envoy.transport_sockets.tls",
				ConfigType: &core.TransportSocket_TypedConfig{
					TypedConfig: tlsAny,
				},
			}

			log.Printf("TLS filter chain configured with SDS using default certificate")
		}
	}

	return filterChain, nil
}

// requestHeadersToAdd turns a client's request_headers into route-level
// header options: names lowercased and sorted so the output is stable, each
// header replacing an inbound one of the same name. Envoy parses the value as
// a substitution format string, where only "%%" is a literal percent, so every
// "%" is doubled to keep the configured value literal. Returns nil when the
// client has no request_headers.
func requestHeadersToAdd(headers map[string]string) []*core.HeaderValueOption {
	if len(headers) == 0 {
		return nil
	}
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		return strings.ToLower(names[i]) < strings.ToLower(names[j])
	})
	options := make([]*core.HeaderValueOption, 0, len(names))
	for _, name := range names {
		options = append(options, &core.HeaderValueOption{
			Header: &core.HeaderValue{
				Key:   strings.ToLower(name),
				Value: strings.ReplaceAll(headers[name], "%", "%%"),
			},
			AppendAction: core.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
		})
	}
	return options
}

func MakeRoutes(config *GatewayConfig) ([]types.Resource, error) {
	// Group routes by domain
	domainRoutes := make(map[string][]*route.Route)
	var wildcardRoutes []*route.Route

	for _, client := range config.Clients {
		if !client.IsEnabled() {
			continue
		}
		timeout, err := time.ParseDuration(client.RouteTimeout)
		if err != nil {
			timeout = 30 * time.Second
		}
		headersToAdd := requestHeadersToAdd(client.RequestHeaders)

		// Helper function to create a route with specific host rewrite and optional prefix rewrite
		createRoute := func(hostRewrite string, prefixRewrite string) *route.Route {
			routeAction := &route.RouteAction{
				ClusterSpecifier: &route.RouteAction_Cluster{
					Cluster: client.ID,
				},
				HostRewriteSpecifier: &route.RouteAction_HostRewriteLiteral{
					HostRewriteLiteral: hostRewrite,
				},
				Timeout: durationpb.New(timeout),
			}

			// Add regex rewrite if prefix_rewrite is configured
			if prefixRewrite != "" {
				// Build regex pattern: ^{prefix}/(.*)
				// This matches the prefix followed by a slash and captures everything after
				pattern := fmt.Sprintf("^%s/(.*)", strings.TrimSuffix(client.Prefix, "/"))

				// Build substitution based on prefix_rewrite value
				var substitution string
				if prefixRewrite == "/" {
					substitution = "/\\1"
				} else {
					// Ensure prefix_rewrite ends with / for proper path construction
					substitution = fmt.Sprintf("%s/\\1", strings.TrimSuffix(prefixRewrite, "/"))
				}

				routeAction.RegexRewrite = &matcher.RegexMatchAndSubstitute{
					Pattern: &matcher.RegexMatcher{
						Regex: pattern,
					},
					Substitution: substitution,
				}
			}

			return &route.Route{
				Match: &route.RouteMatch{
					PathSpecifier: &route.RouteMatch_Prefix{
						Prefix: client.Prefix,
					},
				},
				Action: &route.Route_Route{
					Route: routeAction,
				},
				// The router filter applies these after the golang filter,
				// so they also win over a header the filter set.
				RequestHeadersToAdd: headersToAdd,
			}
		}

		if client.Domain != "" {
			// Split domains and create a route for each with appropriate host rewrite
			domains := strings.Split(client.Domain, ",")
			for _, domain := range domains {
				domain = strings.TrimSpace(domain)

				// Skip empty domains after trimming
				if domain == "" {
					continue
				}

				// Determine host rewrite value for this domain
				// Priority: HostRewrite > current domain (if not wildcard) > Address
				hostRewrite := client.Address
				if client.HostRewrite == "" {
					// If no explicit HostRewrite and domain is not a wildcard, use the domain
					if domain != "*" {
						hostRewrite = domain
					}
					// For wildcard domains, fall back to Address (already set)
				} else {
					// Use explicit HostRewrite for all domains
					hostRewrite = client.HostRewrite
				}

				domainRoutes[domain] = append(domainRoutes[domain], createRoute(hostRewrite, client.PrefixRewrite))
			}
		} else {
			// No domain specified - use wildcard with Address or HostRewrite
			hostRewrite := client.Address
			if client.HostRewrite != "" {
				hostRewrite = client.HostRewrite
			}
			wildcardRoutes = append(wildcardRoutes, createRoute(hostRewrite, client.PrefixRewrite))
		}
	}

	// Create virtual hosts for each unique domain
	var virtualHosts []*route.VirtualHost
	for domain, routes := range domainRoutes {
		// Sort routes by prefix length (longest first) for proper matching
		sortRoutesByPrefix(routes)

		// Create a virtual host name based on domain (sanitized)
		vhName := strings.ReplaceAll(domain, ":", "_")
		vhName = strings.ReplaceAll(vhName, ".", "_")
		vhName = vhName + "_host"

		vh := &route.VirtualHost{
			Name:    vhName,
			Domains: []string{domain},
			Routes:  routes,
		}
		virtualHosts = append(virtualHosts, vh)
	}

	// Add wildcard virtual host if there are any routes without specific domains
	if len(wildcardRoutes) > 0 {
		// Sort routes by prefix length (longest first) for proper matching
		sortRoutesByPrefix(wildcardRoutes)

		vh := &route.VirtualHost{
			Name:    "default_host",
			Domains: []string{"*"},
			Routes:  wildcardRoutes,
		}
		virtualHosts = append(virtualHosts, vh)
	}

	routeConfig := &route.RouteConfiguration{
		Name:         RouteConfig,
		VirtualHosts: virtualHosts,
	}

	return []types.Resource{routeConfig}, nil
}

func MakeClusters(config *GatewayConfig) ([]types.Resource, error) {
	var clusters []types.Resource

	for _, client := range config.Clients {
		if !client.IsEnabled() {
			continue
		}
		c := &cluster.Cluster{
			Name:                 client.ID,
			ClusterDiscoveryType: &cluster.Cluster_Type{Type: cluster.Cluster_STRICT_DNS},
			DnsLookupFamily:      cluster.Cluster_V4_ONLY,
			LbPolicy:             cluster.Cluster_ROUND_ROBIN,
			LoadAssignment: &endpoint.ClusterLoadAssignment{
				ClusterName: client.ID,
				Endpoints: []*endpoint.LocalityLbEndpoints{
					{
						LbEndpoints: []*endpoint.LbEndpoint{
							{
								HostIdentifier: &endpoint.LbEndpoint_Endpoint{
									Endpoint: &endpoint.Endpoint{
										Address: &core.Address{
											Address: &core.Address_SocketAddress{
												SocketAddress: &core.SocketAddress{
													Address: client.Address,
													PortSpecifier: &core.SocketAddress_PortValue{
														PortValue: client.Port,
													},
												},
											},
										},
									},
								},
							},
						},
					},
				},
			},
		}

		// Add TLS if SSL is enabled
		if client.SSL {
			tlsContext := &tls.UpstreamTlsContext{
				Sni: client.Address,
			}
			tlsAny, err := anypb.New(tlsContext)
			if err != nil {
				return nil, fmt.Errorf("failed to marshal TLS context: %w", err)
			}
			c.TransportSocket = &core.TransportSocket{
				Name: "envoy.transport_sockets.tls",
				ConfigType: &core.TransportSocket_TypedConfig{
					TypedConfig: tlsAny,
				},
			}
		}
		clusterIdleTimeout := client.ClusterIdleTimeout
		if clusterIdleTimeout == "" {
			clusterIdleTimeout = "30s"
		}
		duration, err := time.ParseDuration(clusterIdleTimeout)
		if err != nil {
			panic(fmt.Sprintf("failed to parse IdleTimeout: %v", err))
		}

		commonOptions := &core.HttpProtocolOptions{
			IdleTimeout: durationpb.New(duration),
		}
		var httpOptions *http.HttpProtocolOptions

		if !client.SSL {
			// For HTTP (non-TLS), use explicit HTTP/1.1
			httpOptions = &http.HttpProtocolOptions{
				CommonHttpProtocolOptions: commonOptions,
				UpstreamProtocolOptions: &http.HttpProtocolOptions_ExplicitHttpConfig_{
					ExplicitHttpConfig: &http.HttpProtocolOptions_ExplicitHttpConfig{
						ProtocolConfig: &http.HttpProtocolOptions_ExplicitHttpConfig_HttpProtocolOptions{
							HttpProtocolOptions: &core.Http1ProtocolOptions{
								// EnableTrailers: true,                // Allows HTTP/1.1 trailers support
								AcceptHttp_10: false,
							},
						},
					},
				},
			}
		} else {
			// For HTTPS, use auto config with ALPN
			httpOptions = &http.HttpProtocolOptions{
				CommonHttpProtocolOptions: commonOptions,
				UpstreamProtocolOptions: &http.HttpProtocolOptions_AutoConfig{
					AutoConfig: &http.HttpProtocolOptions_AutoHttpConfig{
						Http2ProtocolOptions: &core.Http2ProtocolOptions{
							// Maximum number of concurrent streams per connection
							MaxConcurrentStreams: wrapperspb.UInt32(100),
							// Initial window size for stream-level flow control
							InitialStreamWindowSize: wrapperspb.UInt32(65536), // 64 KB
							// Initial window size for connection-level flow control
							InitialConnectionWindowSize: wrapperspb.UInt32(1048576), // 1 MB
						},
					},
				},
			}
		}

		typedConfig := marshalTypedConfig(httpOptions)

		c.TypedExtensionProtocolOptions = map[string]*anypb.Any{
			"envoy.extensions.upstreams.http.v3.HttpProtocolOptions": typedConfig,
		}

		clusters = append(clusters, c)
	}

	return clusters, nil
}

// sortRoutesByPrefix sorts routes by prefix length (longest first)
// This ensures more specific routes are matched before general ones
func sortRoutesByPrefix(routes []*route.Route) {
	for i := 0; i < len(routes)-1; i++ {
		for j := i + 1; j < len(routes); j++ {
			prefixI := routes[i].GetMatch().GetPrefix()
			prefixJ := routes[j].GetMatch().GetPrefix()
			if len(prefixJ) > len(prefixI) {
				routes[i], routes[j] = routes[j], routes[i]
			}
		}
	}
}

func MakeEndpoints(config *GatewayConfig) ([]types.Resource, error) {
	// Endpoints are included in the cluster LoadAssignment above
	// Return empty for now as we're using static endpoints
	return []types.Resource{}, nil
}

// Helper function to marshal TypedConfig
func marshalTypedConfig(message proto.Message) *anypb.Any {
	typedConfig, err := anypb.New(message)
	if err != nil {
		panic(fmt.Sprintf("failed to marshal TypedConfig: %v", err))
	}
	return typedConfig
}
