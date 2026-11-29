package main

import (
	"strings"
	"testing"

	xdstype "github.com/cncf/xds/go/xds/type/v3"
	golang "github.com/envoyproxy/go-control-plane/contrib/envoy/extensions/filters/http/golang/v3alpha"
	cluster "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	listener "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	route "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	hcm "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	tls "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	"github.com/envoyproxy/go-control-plane/pkg/wellknown"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func TestMakeRoutesWithDomains(t *testing.T) {
	config := &GatewayConfig{
		Clients: []ClientConfig{
			{
				ID:      "keycloak_service",
				Domain:  "idp.example.com",
				Address: "keycloak",
				Port:    8080,
				Prefix:  "/auth",
			},
			{
				ID:      "app_service",
				Domain:  "app.example.com",
				Address: "app",
				Port:    8080,
				Prefix:  "/",
			},
			{
				ID:      "wildcard_service",
				Domain:  "", // No domain specified, should use "*"
				Address: "wildcard",
				Port:    8080,
				Prefix:  "/api",
			},
		},
	}

	routes, err := MakeRoutes(config)
	if err != nil {
		t.Fatalf("MakeRoutes failed: %v", err)
	}

	if len(routes) != 1 {
		t.Fatalf("expected 1 route configuration, got %d", len(routes))
	}

	routeConfig := routes[0].(*route.RouteConfiguration)

	// Should have 3 virtual hosts (2 with domains + 1 wildcard)
	if len(routeConfig.VirtualHosts) != 3 {
		t.Fatalf("expected 3 virtual hosts, got %d", len(routeConfig.VirtualHosts))
	}

	// Find virtual hosts by domain: domainRoutes is a map, so their order is random.
	vh1 := virtualHostByDomain(t, routeConfig, "idp.example.com")
	if vh1.Name != "idp_example_com_host" {
		t.Errorf("expected virtual host name 'idp_example_com_host', got %s", vh1.Name)
	}
	if len(vh1.Domains) != 1 || vh1.Domains[0] != "idp.example.com" {
		t.Errorf("expected domain 'idp.example.com', got %v", vh1.Domains)
	}
	if len(vh1.Routes) != 1 {
		t.Errorf("expected 1 route, got %d", len(vh1.Routes))
	}
	if vh1.Routes[0].GetRoute().GetCluster() != "keycloak_service" {
		t.Errorf("expected cluster 'keycloak_service', got %s", vh1.Routes[0].GetRoute().GetCluster())
	}
	// When domain is specified, host_rewrite_literal should use domain
	if vh1.Routes[0].GetRoute().GetHostRewriteLiteral() != "idp.example.com" {
		t.Errorf("expected host rewrite 'idp.example.com', got %s", vh1.Routes[0].GetRoute().GetHostRewriteLiteral())
	}

	vh2 := virtualHostByDomain(t, routeConfig, "app.example.com")
	if vh2.Name != "app_example_com_host" {
		t.Errorf("expected virtual host name 'app_example_com_host', got %s", vh2.Name)
	}
	if len(vh2.Domains) != 1 || vh2.Domains[0] != "app.example.com" {
		t.Errorf("expected domain 'app.example.com', got %v", vh2.Domains)
	}
	// Should also use domain for host rewrite
	if vh2.Routes[0].GetRoute().GetHostRewriteLiteral() != "app.example.com" {
		t.Errorf("expected host rewrite 'app.example.com', got %s", vh2.Routes[0].GetRoute().GetHostRewriteLiteral())
	}

	// Wildcard virtual host (combined default_host)
	vh3 := virtualHostByDomain(t, routeConfig, "*")
	if vh3.Name != "default_host" {
		t.Errorf("expected virtual host name 'default_host', got %s", vh3.Name)
	}
	if len(vh3.Domains) != 1 || vh3.Domains[0] != "*" {
		t.Errorf("expected wildcard domain '*', got %v", vh3.Domains)
	}
	// Should have the route from wildcard_service
	if len(vh3.Routes) != 1 {
		t.Errorf("expected 1 route in wildcard host, got %d", len(vh3.Routes))
	}
	// Without domain, host_rewrite_literal should use address
	if vh3.Routes[0].GetRoute().GetHostRewriteLiteral() != "wildcard" {
		t.Errorf("expected host rewrite 'wildcard' (address), got %s", vh3.Routes[0].GetRoute().GetHostRewriteLiteral())
	}
}

func TestMakeRoutesSkipsDisabledClients(t *testing.T) {
	config := &GatewayConfig{
		Clients: []ClientConfig{
			{
				// Default: Enabled is nil → treated as enabled.
				ID:      "enabled_default_service",
				Domain:  "enabled.example.com",
				Address: "enabled-backend",
				Port:    8080,
				Prefix:  "/",
			},
			{
				ID:      "disabled_service",
				Domain:  "disabled.example.com",
				Address: "disabled-backend",
				Port:    8080,
				Prefix:  "/",
				Enabled: boolPtr(false),
			},
			{
				ID:      "explicitly_enabled_service",
				Domain:  "explicit.example.com",
				Address: "explicit-backend",
				Port:    8080,
				Prefix:  "/",
				Enabled: boolPtr(true),
			},
		},
	}

	routes, err := MakeRoutes(config)
	if err != nil {
		t.Fatalf("MakeRoutes failed: %v", err)
	}

	if len(routes) != 1 {
		t.Fatalf("expected 1 route configuration, got %d", len(routes))
	}

	routeConfig := routes[0].(*route.RouteConfiguration)

	// Should have exactly 2 virtual hosts (the disabled client should be omitted).
	if len(routeConfig.VirtualHosts) != 2 {
		t.Fatalf("expected 2 virtual hosts, got %d", len(routeConfig.VirtualHosts))
	}

	for _, vh := range routeConfig.VirtualHosts {
		// No virtual host should be for the disabled domain.
		for _, d := range vh.Domains {
			if d == "disabled.example.com" {
				t.Errorf("disabled client domain %q must not appear in virtual hosts", d)
			}
		}
		// No route should target the disabled cluster.
		for _, r := range vh.Routes {
			if r.GetRoute().GetCluster() == "disabled_service" {
				t.Errorf("disabled cluster 'disabled_service' must not appear in routes")
			}
		}
	}

	// Sanity: ensure the enabled clusters do appear.
	wantClusters := map[string]bool{
		"enabled_default_service":    false,
		"explicitly_enabled_service": false,
	}
	for _, vh := range routeConfig.VirtualHosts {
		for _, r := range vh.Routes {
			cluster := r.GetRoute().GetCluster()
			if _, ok := wantClusters[cluster]; ok {
				wantClusters[cluster] = true
			}
		}
	}
	for cluster, found := range wantClusters {
		if !found {
			t.Errorf("expected cluster %q to be present in routes", cluster)
		}
	}
}

func TestMakeRoutesWithMultipleWildcards(t *testing.T) {
	// Test that multiple clients without domains are combined into one wildcard host
	config := &GatewayConfig{
		Clients: []ClientConfig{
			{
				ID:      "api_service",
				Domain:  "", // No domain
				Address: "api",
				Port:    8080,
				Prefix:  "/api",
			},
			{
				ID:      "web_service",
				Domain:  "", // No domain
				Address: "web",
				Port:    8080,
				Prefix:  "/",
			},
			{
				ID:      "specific_service",
				Domain:  "app.example.com",
				Address: "app",
				Port:    8080,
				Prefix:  "/",
			},
		},
	}

	routes, err := MakeRoutes(config)
	if err != nil {
		t.Fatalf("MakeRoutes failed: %v", err)
	}

	routeConfig := routes[0].(*route.RouteConfiguration)

	// Should have 2 virtual hosts: 1 for specific domain, 1 for wildcard
	if len(routeConfig.VirtualHosts) != 2 {
		t.Fatalf("expected 2 virtual hosts, got %d", len(routeConfig.VirtualHosts))
	}

	// Find the wildcard host
	var wildcardHost *route.VirtualHost
	for _, vh := range routeConfig.VirtualHosts {
		if vh.Name == "default_host" {
			wildcardHost = vh
			break
		}
	}

	if wildcardHost == nil {
		t.Fatal("wildcard host 'default_host' not found")
	}

	// Wildcard host should have both routes from clients without domains
	if len(wildcardHost.Routes) != 2 {
		t.Errorf("expected 2 routes in wildcard host, got %d", len(wildcardHost.Routes))
	}

	// Check route ordering (longer prefix first)
	if wildcardHost.Routes[0].GetMatch().GetPrefix() != "/api" {
		t.Errorf("expected first route prefix '/api', got %s", wildcardHost.Routes[0].GetMatch().GetPrefix())
	}
	if wildcardHost.Routes[1].GetMatch().GetPrefix() != "/" {
		t.Errorf("expected second route prefix '/', got %s", wildcardHost.Routes[1].GetMatch().GetPrefix())
	}
}

func TestMakeClustersSkipsDisabledClients(t *testing.T) {
	config := &GatewayConfig{
		Clients: []ClientConfig{
			{
				// Default: Enabled is nil → treated as enabled.
				ID:      "enabled_default_service",
				Domain:  "enabled.example.com",
				Address: "enabled-backend",
				Port:    8080,
				Prefix:  "/",
			},
			{
				ID:      "disabled_service",
				Domain:  "disabled.example.com",
				Address: "disabled-backend",
				Port:    8080,
				Prefix:  "/",
				Enabled: boolPtr(false),
			},
			{
				ID:      "explicitly_enabled_service",
				Domain:  "explicit.example.com",
				Address: "explicit-backend",
				Port:    8080,
				Prefix:  "/",
				Enabled: boolPtr(true),
			},
		},
	}

	clusters, err := MakeClusters(config)
	if err != nil {
		t.Fatalf("MakeClusters failed: %v", err)
	}

	// Should have exactly 2 cluster resources (the disabled client should be omitted).
	if len(clusters) != 2 {
		t.Fatalf("expected 2 cluster resources, got %d", len(clusters))
	}

	wantClusters := map[string]bool{
		"enabled_default_service":    false,
		"explicitly_enabled_service": false,
	}
	for _, res := range clusters {
		c, ok := res.(*cluster.Cluster)
		if !ok {
			t.Fatalf("expected *cluster.Cluster resource, got %T", res)
		}
		if c.Name == "disabled_service" {
			t.Errorf("disabled cluster 'disabled_service' must not appear in clusters")
		}
		if _, exists := wantClusters[c.Name]; exists {
			wantClusters[c.Name] = true
		}
	}
	for name, found := range wantClusters {
		if !found {
			t.Errorf("expected cluster %q to be present", name)
		}
	}
}

// extractClustersStruct walks the listener -> HCM -> golang filter -> typed
// struct -> "clusters" field and returns the per-client struct map.
func extractClustersStruct(t *testing.T, lst *listener.Listener) map[string]struct{} {
	t.Helper()

	if len(lst.FilterChains) == 0 || len(lst.FilterChains[0].Filters) == 0 {
		t.Fatal("listener has no HTTP connection manager filter")
	}
	hcmAny := lst.FilterChains[0].Filters[0].GetTypedConfig()
	if hcmAny == nil {
		t.Fatal("HCM filter has no typed config")
	}
	var manager hcm.HttpConnectionManager
	if err := hcmAny.UnmarshalTo(&manager); err != nil {
		t.Fatalf("unmarshal HCM: %v", err)
	}

	var golangFilterCfg golang.Config
	found := false
	for _, hf := range manager.HttpFilters {
		if hf.Name != "envoy.filters.http.golang" {
			continue
		}
		if err := hf.GetTypedConfig().UnmarshalTo(&golangFilterCfg); err != nil {
			t.Fatalf("unmarshal golang filter: %v", err)
		}
		found = true
		break
	}
	if !found {
		t.Fatal("envoy.filters.http.golang filter not found in HCM filters")
	}

	var typed xdstype.TypedStruct
	if err := golangFilterCfg.PluginConfig.UnmarshalTo(&typed); err != nil {
		t.Fatalf("unmarshal TypedStruct: %v", err)
	}

	clustersField, ok := typed.Value.Fields["clusters"]
	if !ok {
		t.Fatal("plugin config missing 'clusters' field")
	}
	clustersStruct := clustersField.GetStructValue()
	if clustersStruct == nil {
		t.Fatal("'clusters' field is not a struct")
	}

	keys := make(map[string]struct{}, len(clustersStruct.Fields))
	for k := range clustersStruct.Fields {
		keys[k] = struct{}{}
	}
	return keys
}

// TestMakeListenerSkipsDisabledClientsFromPluginConfig asserts that disabled
// clients do not appear in the per-cluster filter config map sent to the Go
// plugin.
func TestMakeListenerSkipsDisabledClientsFromPluginConfig(t *testing.T) {
	cfg := &GatewayConfig{
		Plugin: PluginConfig{LibraryPath: "/app/filter.so"},
		Providers: map[string]ProviderConfig{
			"default": {
				IssuerURL:    "https://issuer.example.com",
				ClientID:     "cid",
				ClientSecret: "secret",
			},
		},
		DefaultProvider: "default",
		Listener:        ListenerConfig{Address: "0.0.0.0", Port: 8080},
		Clients: []ClientConfig{
			{
				// Default Enabled is nil → enabled.
				ID:      "enabled_default_service",
				Address: "enabled-backend",
				Port:    8080,
				Prefix:  "/",
			},
			{
				ID:      "disabled_service",
				Address: "disabled-backend",
				Port:    8080,
				Prefix:  "/",
				Enabled: boolPtr(false),
			},
			{
				ID:      "explicitly_enabled_service",
				Address: "explicit-backend",
				Port:    8080,
				Prefix:  "/",
				Enabled: boolPtr(true),
			},
		},
	}

	listeners, err := MakeListener(cfg)
	if err != nil {
		t.Fatalf("MakeListener failed: %v", err)
	}
	if len(listeners) == 0 {
		t.Fatal("expected at least one listener")
	}
	lst, ok := listeners[0].(*listener.Listener)
	if !ok {
		t.Fatalf("listeners[0] is %T, want *listener.Listener", listeners[0])
	}

	keys := extractClustersStruct(t, lst)
	if _, leaked := keys["disabled_service"]; leaked {
		t.Errorf("disabled client must not appear in plugin clusters map; have keys %v", keys)
	}
	if _, ok := keys["enabled_default_service"]; !ok {
		t.Errorf("enabled_default_service missing from plugin clusters map; have keys %v", keys)
	}
	if _, ok := keys["explicitly_enabled_service"]; !ok {
		t.Errorf("explicitly_enabled_service missing from plugin clusters map; have keys %v", keys)
	}
	if len(keys) != 2 {
		t.Errorf("expected 2 entries in plugin clusters map, got %d (%v)", len(keys), keys)
	}
}

// TestMakeListenerSkipsDisabledClientsFromTLSDomains asserts that a disabled
// client with tls: true does not contribute to SDS certificate provisioning.
func TestMakeListenerSkipsDisabledClientsFromTLSDomains(t *testing.T) {
	cfg := &GatewayConfig{
		Plugin: PluginConfig{LibraryPath: "/app/filter.so"},
		Providers: map[string]ProviderConfig{
			"default": {
				IssuerURL:    "https://issuer.example.com",
				ClientID:     "cid",
				ClientSecret: "secret",
			},
		},
		DefaultProvider: "default",
		Listener:        ListenerConfig{Address: "0.0.0.0", Port: 8080, TLSPort: 8443},
		SSL:             SSLConfig{Enabled: true},
		Clients: []ClientConfig{
			{
				ID:      "enabled_tls_service",
				Address: "enabled-backend",
				Port:    8080,
				Prefix:  "/",
				TLS:     true,
				Domain:  "enabled.example.com",
			},
			{
				ID:      "disabled_tls_service",
				Address: "disabled-backend",
				Port:    8080,
				Prefix:  "/",
				TLS:     true,
				Domain:  "disabled.example.com",
				Enabled: boolPtr(false),
			},
		},
	}

	listeners, err := MakeListener(cfg)
	if err != nil {
		t.Fatalf("MakeListener failed: %v", err)
	}

	// Locate the HTTPS listener (the one with TransportSocket configured).
	var httpsListener *listener.Listener
	for _, res := range listeners {
		l, ok := res.(*listener.Listener)
		if !ok {
			continue
		}
		if l.Name == HTTPSListenerName {
			httpsListener = l
			break
		}
	}
	if httpsListener == nil {
		t.Fatalf("HTTPS listener not found; got %d listener resources", len(listeners))
	}

	if len(httpsListener.FilterChains) == 0 {
		t.Fatal("HTTPS listener has no filter chains")
	}
	ts := httpsListener.FilterChains[0].GetTransportSocket()
	if ts == nil {
		t.Fatal("HTTPS filter chain has no TransportSocket configured")
	}

	var dtlsCtx tls.DownstreamTlsContext
	if err := ts.GetTypedConfig().UnmarshalTo(&dtlsCtx); err != nil {
		t.Fatalf("unmarshal DownstreamTlsContext: %v", err)
	}

	common := dtlsCtx.GetCommonTlsContext()
	if common == nil {
		t.Fatal("DownstreamTlsContext.CommonTlsContext is nil")
	}

	// Verify only the enabled client's secret is present.
	wantSecret := GetSecretName("enabled.example.com")
	disabledSecret := GetSecretName("disabled.example.com")

	sdsConfigs := common.GetTlsCertificateSdsSecretConfigs()
	if len(sdsConfigs) != 1 {
		t.Fatalf("expected 1 SDS secret config, got %d (%+v)", len(sdsConfigs), sdsConfigs)
	}
	if sdsConfigs[0].GetName() != wantSecret {
		t.Errorf("expected SDS secret name %q, got %q", wantSecret, sdsConfigs[0].GetName())
	}
	for _, sc := range sdsConfigs {
		if sc.GetName() == disabledSecret {
			t.Errorf("disabled client domain produced SDS secret %q (must be skipped)", disabledSecret)
		}
	}
}

// extractPluginTypedStruct decodes the HCM Any returned by createHTTPConnectionManager
// and returns the TypedStruct value embedded in the golang filter's plugin config.
func extractPluginTypedStruct(t *testing.T, managerAny *anypb.Any) *structpb.Struct {
	t.Helper()
	var manager hcm.HttpConnectionManager
	if err := managerAny.UnmarshalTo(&manager); err != nil {
		t.Fatalf("unmarshal HCM: %v", err)
	}
	var golangFilterCfg golang.Config
	found := false
	for _, hf := range manager.HttpFilters {
		if hf.Name != "envoy.filters.http.golang" {
			continue
		}
		if err := hf.GetTypedConfig().UnmarshalTo(&golangFilterCfg); err != nil {
			t.Fatalf("unmarshal golang filter: %v", err)
		}
		found = true
		break
	}
	if !found {
		t.Fatal("envoy.filters.http.golang filter not found")
	}
	var typed xdstype.TypedStruct
	if err := golangFilterCfg.PluginConfig.UnmarshalTo(&typed); err != nil {
		t.Fatalf("unmarshal TypedStruct: %v", err)
	}
	return typed.Value
}

// pluginStructFor builds a minimal GatewayConfig with the given providers ("kc" as
// default), runs createHTTPConnectionManager and returns the decoded plugin config.
func pluginStructFor(t *testing.T, providers map[string]ProviderConfig) *structpb.Struct {
	t.Helper()
	cfg := &GatewayConfig{
		Plugin:          PluginConfig{LibraryPath: "/app/filter.so"},
		DefaultProvider: "kc",
		Providers:       providers,
		Listener:        ListenerConfig{Address: "0.0.0.0", Port: 8080},
	}
	managerAny, err := createHTTPConnectionManager(cfg)
	if err != nil {
		t.Fatalf("createHTTPConnectionManager: %v", err)
	}
	return extractPluginTypedStruct(t, managerAny)
}

// TestProviderAllowedUsersSerialization verifies that ProviderConfig.AllowedUsers is
// lowercased and written into the plugin config under providers.<name>.allowed_users.
func TestProviderAllowedUsersSerialization(t *testing.T) {
	pluginStruct := pluginStructFor(t, map[string]ProviderConfig{
		"kc": {
			IssuerURL:    "https://issuer.example.com",
			ClientID:     "cid",
			ClientSecret: "secret",
			AllowedUsers: []string{"Alice", "BOB"},
		},
	})

	providersField, ok := pluginStruct.Fields["providers"]
	if !ok {
		t.Fatal("plugin config missing 'providers' field")
	}
	kcField, ok := providersField.GetStructValue().Fields["kc"]
	if !ok {
		t.Fatal("providers map missing 'kc' entry")
	}
	allowedField, ok := kcField.GetStructValue().Fields["allowed_users"]
	if !ok {
		t.Fatal("providers.kc missing 'allowed_users' field")
	}
	vals := allowedField.GetListValue().GetValues()
	if len(vals) != 2 {
		t.Fatalf("expected 2 allowed_users entries, got %d", len(vals))
	}
	want := []string{"alice", "bob"}
	for i, v := range vals {
		if v.GetStringValue() != want[i] {
			t.Errorf("allowed_users[%d]: got %q, want %q", i, v.GetStringValue(), want[i])
		}
	}
}

// TestProviderAllowedUsersOmittedWhenEmpty verifies that providers with no AllowedUsers
// do not emit an allowed_users key in the serialized plugin config.
func TestProviderAllowedUsersOmittedWhenEmpty(t *testing.T) {
	pluginStruct := pluginStructFor(t, map[string]ProviderConfig{
		"kc": {
			IssuerURL:    "https://issuer.example.com",
			ClientID:     "cid",
			ClientSecret: "secret",
			// AllowedUsers intentionally absent
		},
	})

	providersField, ok := pluginStruct.Fields["providers"]
	if !ok {
		t.Fatal("plugin config missing 'providers' field")
	}
	kcField, ok := providersField.GetStructValue().Fields["kc"]
	if !ok {
		t.Fatal("providers map missing 'kc' entry")
	}
	if _, present := kcField.GetStructValue().Fields["allowed_users"]; present {
		t.Error("providers.kc must not have 'allowed_users' key when AllowedUsers is empty")
	}
}

// TestPluginConfigOmitsSkipAuthHeaderName verifies that the plugin config no longer
// carries skip_auth_header_name: any client could send that header and bypass auth (issue #3).
func TestPluginConfigOmitsSkipAuthHeaderName(t *testing.T) {
	pluginStruct := pluginStructFor(t, map[string]ProviderConfig{
		"kc": {
			IssuerURL:    "https://issuer.example.com",
			ClientID:     "cid",
			ClientSecret: "secret",
		},
	})

	// Sanity check: the decoded struct is the real plugin config.
	if _, ok := pluginStruct.Fields["user_id_header_name"]; !ok {
		t.Fatal("plugin config missing 'user_id_header_name' field")
	}
	if v, present := pluginStruct.Fields["skip_auth_header_name"]; present {
		t.Errorf("plugin config must not have 'skip_auth_header_name' key, got %q", v.GetStringValue())
	}
}

// assertPathNormalization fails the test unless the HCM normalizes paths the
// way the gateway is configured to, before route selection and the auth
// filter (issue #8).
func assertPathNormalization(t *testing.T, m *hcm.HttpConnectionManager, keepEncodedSlashes bool) {
	t.Helper()
	if !m.GetNormalizePath().GetValue() {
		t.Error("normalize_path must be true")
	}
	wantMerge, wantEscaped := true, hcm.HttpConnectionManager_UNESCAPE_AND_REDIRECT
	if keepEncodedSlashes {
		wantMerge, wantEscaped = false, hcm.HttpConnectionManager_KEEP_UNCHANGED
	}
	if m.GetMergeSlashes() != wantMerge {
		t.Errorf("merge_slashes = %v, want %v", m.GetMergeSlashes(), wantMerge)
	}
	if got := m.GetPathWithEscapedSlashesAction(); got != wantEscaped {
		t.Errorf("path_with_escaped_slashes_action = %v, want %v", got, wantEscaped)
	}
}

func TestHTTPConnectionManagerNormalizesPaths(t *testing.T) {
	for _, keep := range []bool{false, true} {
		cfg := &GatewayConfig{
			Plugin:          PluginConfig{LibraryPath: "/app/filter.so"},
			DefaultProvider: "kc",
			Providers:       map[string]ProviderConfig{"kc": {IssuerURL: "https://issuer.example.com", ClientID: "cid"}},
			Listener:        ListenerConfig{Address: "0.0.0.0", Port: 8080, KeepEncodedSlashes: keep},
		}
		managerAny, err := createHTTPConnectionManager(cfg)
		if err != nil {
			t.Fatalf("createHTTPConnectionManager: %v", err)
		}
		var m hcm.HttpConnectionManager
		if err := managerAny.UnmarshalTo(&m); err != nil {
			t.Fatalf("unmarshal HCM: %v", err)
		}
		assertPathNormalization(t, &m, keep)

		// A template that weakens the settings must not win.
		templateAny, err := anypb.New(&hcm.HttpConnectionManager{
			StatPrefix:                   "template",
			NormalizePath:                wrapperspb.Bool(false),
			MergeSlashes:                 !keep,
			PathWithEscapedSlashesAction: hcm.HttpConnectionManager_REJECT_REQUEST,
		})
		if err != nil {
			t.Fatalf("marshal template HCM: %v", err)
		}
		merged, err := mergeHttpConnectionManagers(
			&listener.Filter{Name: wellknown.HTTPConnectionManager, ConfigType: &listener.Filter_TypedConfig{TypedConfig: templateAny}},
			&listener.Filter{Name: wellknown.HTTPConnectionManager, ConfigType: &listener.Filter_TypedConfig{TypedConfig: managerAny}},
		)
		if err != nil {
			t.Fatalf("mergeHttpConnectionManagers: %v", err)
		}
		var mm hcm.HttpConnectionManager
		if err := merged.GetTypedConfig().UnmarshalTo(&mm); err != nil {
			t.Fatalf("unmarshal merged HCM: %v", err)
		}
		assertPathNormalization(t, &mm, keep)
	}
}

// TestClientMCPSerialization verifies that the client mcp block reaches the
// plugin config under clusters.<id>.mcp, and only for enabled clients that set it.
func TestClientMCPSerialization(t *testing.T) {
	disabled := false
	cfg := &GatewayConfig{
		Plugin:          PluginConfig{LibraryPath: "/app/filter.so"},
		DefaultProvider: "kc",
		Providers: map[string]ProviderConfig{
			"kc": {IssuerURL: "https://issuer.example.com", ClientID: "cid", ClientSecret: "secret"},
		},
		Listener: ListenerConfig{Address: "0.0.0.0", Port: 8080},
		Clients: []ClientConfig{
			{ID: "pack", Address: "a", Port: 1, Prefix: "/", MCP: &MCPConfig{Path: "/mcp", Resource: "https://romanian.example/mcp", Scopes: []string{"openid", "profile"}}},
			{ID: "noscopes", Address: "d", Port: 1, Prefix: "/", MCP: &MCPConfig{Path: "/mcp", Resource: "https://english.example/mcp"}},
			{ID: "plain", Address: "b", Port: 1, Prefix: "/"},
			{ID: "off", Address: "c", Port: 1, Prefix: "/", Enabled: &disabled, MCP: &MCPConfig{Path: "/mcp", Resource: "https://off.example/mcp"}},
		},
	}
	managerAny, err := createHTTPConnectionManager(cfg)
	if err != nil {
		t.Fatalf("createHTTPConnectionManager: %v", err)
	}
	clusters := extractPluginTypedStruct(t, managerAny).Fields["clusters"].GetStructValue().Fields

	mcp := clusters["pack"].GetStructValue().Fields["mcp"].GetStructValue()
	if mcp == nil {
		t.Fatal("clusters.pack missing mcp")
	}
	if got := mcp.Fields["path"].GetStringValue(); got != "/mcp" {
		t.Errorf("mcp.path = %q, want /mcp", got)
	}
	if got := mcp.Fields["resource"].GetStringValue(); got != "https://romanian.example/mcp" {
		t.Errorf("mcp.resource = %q", got)
	}
	var scopes []string
	for _, v := range mcp.Fields["scopes"].GetListValue().GetValues() {
		scopes = append(scopes, v.GetStringValue())
	}
	if strings.Join(scopes, " ") != "openid profile" {
		t.Errorf("mcp.scopes = %v, want [openid profile]", scopes)
	}
	if _, ok := clusters["noscopes"].GetStructValue().Fields["mcp"].GetStructValue().Fields["scopes"]; ok {
		t.Error("clusters.noscopes.mcp must not carry scopes")
	}
	if _, ok := clusters["plain"].GetStructValue().Fields["mcp"]; ok {
		t.Error("clusters.plain must not carry mcp")
	}
	if _, ok := clusters["off"]; ok {
		t.Error("disabled client must not be emitted")
	}
}

// TestClientUpstreamOAuthPathsSerialization verifies upstream_oauth_paths is
// rendered into the filter's cluster config as a list, and omitted when unset.
func TestClientUpstreamOAuthPathsSerialization(t *testing.T) {
	cfg := &GatewayConfig{
		Plugin:          PluginConfig{LibraryPath: "/app/filter.so"},
		DefaultProvider: "kc",
		Providers: map[string]ProviderConfig{
			"kc": {IssuerURL: "https://issuer.example.com", ClientID: "cid", ClientSecret: "secret"},
		},
		Listener: ListenerConfig{Address: "0.0.0.0", Port: 8080},
		Clients: []ClientConfig{
			{ID: "trimnews", Address: "a", Port: 1, Prefix: "/",
				UpstreamOAuthPaths: []string{"/oauth/authorize", "/oauth/token", "/oauth/revoke"},
				ExcludePaths:       []string{"/oauth/token", "/oauth/revoke"}},
			{ID: "plain", Address: "b", Port: 1, Prefix: "/"},
		},
	}
	managerAny, err := createHTTPConnectionManager(cfg)
	if err != nil {
		t.Fatalf("createHTTPConnectionManager: %v", err)
	}
	clusters := extractPluginTypedStruct(t, managerAny).Fields["clusters"].GetStructValue().Fields

	list := clusters["trimnews"].GetStructValue().Fields["upstream_oauth_paths"].GetListValue()
	if list == nil {
		t.Fatal("clusters.trimnews missing upstream_oauth_paths")
	}
	var paths []string
	for _, v := range list.GetValues() {
		paths = append(paths, v.GetStringValue())
	}
	if strings.Join(paths, " ") != "/oauth/authorize /oauth/token /oauth/revoke" {
		t.Errorf("upstream_oauth_paths = %v", paths)
	}
	if _, ok := clusters["plain"].GetStructValue().Fields["upstream_oauth_paths"]; ok {
		t.Error("clusters.plain must not carry upstream_oauth_paths")
	}
}

// virtualHostByDomain returns the one virtual host serving domain. Virtual
// hosts for named domains come from a map, so tests must not rely on their order.
func virtualHostByDomain(t *testing.T, rc *route.RouteConfiguration, domain string) *route.VirtualHost {
	t.Helper()
	var found *route.VirtualHost
	for _, vh := range rc.VirtualHosts {
		for _, d := range vh.Domains {
			if d != domain {
				continue
			}
			if found != nil {
				t.Fatalf("domain %q served by more than one virtual host (%s, %s)", domain, found.Name, vh.Name)
			}
			found = vh
		}
	}
	if found == nil {
		t.Fatalf("no virtual host for domain %q", domain)
	}
	return found
}

// routeForCluster returns the one route in vh that targets cluster.
func routeForCluster(t *testing.T, vh *route.VirtualHost, cluster string) *route.Route {
	t.Helper()
	var found *route.Route
	for _, r := range vh.Routes {
		if r.GetRoute().GetCluster() != cluster {
			continue
		}
		if found != nil {
			t.Fatalf("virtual host %s has more than one route to cluster %q", vh.Name, cluster)
		}
		found = r
	}
	if found == nil {
		t.Fatalf("virtual host %s has no route to cluster %q", vh.Name, cluster)
	}
	return found
}

// makeRouteConfig runs MakeRoutes and returns the single RouteConfiguration.
func makeRouteConfig(t *testing.T, cfg *GatewayConfig) *route.RouteConfiguration {
	t.Helper()
	resources, err := MakeRoutes(cfg)
	if err != nil {
		t.Fatalf("MakeRoutes failed: %v", err)
	}
	if len(resources) != 1 {
		t.Fatalf("expected 1 route configuration, got %d", len(resources))
	}
	rc, ok := resources[0].(*route.RouteConfiguration)
	if !ok {
		t.Fatalf("resource is %T, want *route.RouteConfiguration", resources[0])
	}
	return rc
}

type wantHeader struct{ key, value string }

// assertRequestHeaders fails unless r adds exactly want, in order, each with
// OVERWRITE_IF_EXISTS_OR_ADD.
func assertRequestHeaders(t *testing.T, r *route.Route, want []wantHeader) {
	t.Helper()
	got := r.GetRequestHeadersToAdd()
	if len(got) != len(want) {
		t.Fatalf("route to %s: got %d request_headers_to_add, want %d (%v)", r.GetRoute().GetCluster(), len(got), len(want), got)
	}
	for i, w := range want {
		h := got[i]
		if h.GetHeader().GetKey() != w.key || h.GetHeader().GetValue() != w.value {
			t.Errorf("route to %s: request_headers_to_add[%d] = %q: %q, want %q: %q",
				r.GetRoute().GetCluster(), i, h.GetHeader().GetKey(), h.GetHeader().GetValue(), w.key, w.value)
		}
		if h.GetAppendAction() != core.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD {
			t.Errorf("route to %s: request_headers_to_add[%d] append_action = %v, want OVERWRITE_IF_EXISTS_OR_ADD",
				r.GetRoute().GetCluster(), i, h.GetAppendAction())
		}
	}
}

// TestMakeRoutesRequestHeaders verifies a client's request_headers become
// route-level request_headers_to_add: lowercased, sorted, overwriting, and
// with "%" escaped so Envoy reads the value literally.
func TestMakeRoutesRequestHeaders(t *testing.T) {
	rc := makeRouteConfig(t, &GatewayConfig{
		Clients: []ClientConfig{
			{
				ID:      "go-ask",
				Domain:  "ask.example.com",
				Address: "10.0.0.2",
				Port:    8080,
				Prefix:  "/",
				RequestHeaders: map[string]string{
					"X-Upstream-Key": "plain",
					"Authorization":  "Bearer abc",
					"X-Percent":      "a%b",
					"X-Format":       "%REQ(x)%",
				},
			},
		},
	})

	r := routeForCluster(t, virtualHostByDomain(t, rc, "ask.example.com"), "go-ask")
	assertRequestHeaders(t, r, []wantHeader{
		{"authorization", "Bearer abc"},
		{"x-format", "%%REQ(x)%%"},
		{"x-percent", "a%%b"},
		{"x-upstream-key", "plain"},
	})

	// Structural check only: HeaderValue is not strict, so this does not
	// apply Envoy's header name rules or parse the value as a format string.
	if err := rc.Validate(); err != nil {
		t.Errorf("RouteConfiguration.Validate: %v", err)
	}
}

// TestMakeRoutesRequestHeadersOnEveryRoute verifies the headers reach every
// route a client gets: each of its domains, the wildcard host, and excluded
// clients alike.
func TestMakeRoutesRequestHeadersOnEveryRoute(t *testing.T) {
	headers := map[string]string{"X-Token": "secret"}
	want := []wantHeader{{"x-token", "secret"}}
	rc := makeRouteConfig(t, &GatewayConfig{
		Clients: []ClientConfig{
			{
				ID:             "multi",
				Domain:         "a.example.com, b.example.com,c.example.com",
				Address:        "multi-backend",
				Port:           8080,
				Prefix:         "/",
				RequestHeaders: headers,
			},
			{
				ID:             "nodomain",
				Address:        "nodomain-backend",
				Port:           8080,
				Prefix:         "/api",
				RequestHeaders: headers,
			},
			{
				ID:             "public",
				Domain:         "public.example.com",
				Address:        "public-backend",
				Port:           8080,
				Prefix:         "/",
				Exclude:        true,
				RequestHeaders: headers,
			},
		},
	})

	for _, domain := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		assertRequestHeaders(t, routeForCluster(t, virtualHostByDomain(t, rc, domain), "multi"), want)
	}
	assertRequestHeaders(t, routeForCluster(t, virtualHostByDomain(t, rc, "*"), "nodomain"), want)
	assertRequestHeaders(t, routeForCluster(t, virtualHostByDomain(t, rc, "public.example.com"), "public"), want)
}

// TestMakeRoutesRequestHeadersScopedToClient verifies the headers stay on
// the client that sets them, a disabled client produces no route, and the
// headers never reach the golang filter's per-cluster config.
func TestMakeRoutesRequestHeadersScopedToClient(t *testing.T) {
	cfg := &GatewayConfig{
		Plugin:          PluginConfig{LibraryPath: "/app/filter.so"},
		DefaultProvider: "kc",
		Providers: map[string]ProviderConfig{
			"kc": {IssuerURL: "https://issuer.example.com", ClientID: "cid", ClientSecret: "secret"},
		},
		Listener: ListenerConfig{Address: "0.0.0.0", Port: 8080},
		Clients: []ClientConfig{
			{
				ID:             "with-headers",
				Domain:         "shared.example.com",
				Address:        "a",
				Port:           8080,
				Prefix:         "/api",
				RequestHeaders: map[string]string{"Authorization": "Bearer upstream-only-token"},
			},
			{
				ID:      "without-headers",
				Domain:  "shared.example.com",
				Address: "b",
				Port:    8080,
				Prefix:  "/",
			},
			{
				ID:             "disabled",
				Domain:         "disabled.example.com",
				Address:        "c",
				Port:           8080,
				Prefix:         "/",
				Enabled:        boolPtr(false),
				RequestHeaders: map[string]string{"X-Disabled": "never-emitted"},
			},
		},
	}

	rc := makeRouteConfig(t, cfg)
	vh := virtualHostByDomain(t, rc, "shared.example.com")
	assertRequestHeaders(t, routeForCluster(t, vh, "with-headers"), []wantHeader{{"authorization", "Bearer upstream-only-token"}})
	if got := routeForCluster(t, vh, "without-headers").RequestHeadersToAdd; got != nil {
		t.Errorf("route to without-headers: RequestHeadersToAdd = %v, want nil", got)
	}

	for _, v := range rc.VirtualHosts {
		for _, r := range v.Routes {
			if r.GetRoute().GetCluster() == "disabled" {
				t.Errorf("disabled client must produce no route (found in %s)", v.Name)
			}
		}
	}

	listeners, err := MakeListener(cfg)
	if err != nil {
		t.Fatalf("MakeListener failed: %v", err)
	}
	if len(listeners) == 0 {
		t.Fatal("expected at least one listener")
	}
	lst, ok := listeners[0].(*listener.Listener)
	if !ok {
		t.Fatalf("listeners[0] is %T, want *listener.Listener", listeners[0])
	}
	if len(lst.FilterChains) == 0 || len(lst.FilterChains[0].Filters) == 0 {
		t.Fatal("listener has no HTTP connection manager filter")
	}
	plugin := extractPluginTypedStruct(t, lst.FilterChains[0].Filters[0].GetTypedConfig())
	clusters := plugin.Fields["clusters"].GetStructValue()
	if clusters == nil {
		t.Fatal("plugin config missing 'clusters' struct")
	}
	if _, ok := clusters.Fields["with-headers"].GetStructValue().Fields["request_headers"]; ok {
		t.Error("clusters.with-headers must not carry request_headers")
	}
	pluginJSON, err := protojson.Marshal(plugin)
	if err != nil {
		t.Fatalf("marshal plugin config: %v", err)
	}
	for _, leak := range []string{"request_headers", "upstream-only-token", "never-emitted"} {
		if strings.Contains(string(pluginJSON), leak) {
			t.Errorf("plugin config must not contain %q: %s", leak, pluginJSON)
		}
	}
}
