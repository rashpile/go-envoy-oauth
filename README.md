# go-envoy-oauth

A Go-based HTTP filter for Envoy Proxy that provides OAuth 2.0 and OpenID Connect authentication. This filter allows you to secure your APIs by authenticating requests against an OAuth provider before they reach your backend services.

## Features

- OAuth 2.0 and OpenID Connect authentication
- Session management with configurable cookie settings
- Support for multiple OAuth providers
- Flexible path-based authentication rules
- Cluster-specific authentication configurations
- User information propagation via headers
- Secure cookie handling with configurable attributes
- Support for token refresh
- Configurable authentication bypass options

## How It Works

The filter intercepts incoming HTTP requests at the Envoy gateway and:

1. Checks if the request path is excluded from authentication
2. Validates the session cookie if present
3. For unauthenticated requests, redirects to the OAuth provider's login page
4. Handles OAuth callbacks and creates sessions
5. Adds user information to request headers for downstream services
6. Allows valid requests to proceed to backend services
7. Rejects invalid requests with appropriate HTTP status codes

## Quick Start

### Prerequisites

- Docker
- Go 1.27+
- Envoy Proxy v1.40.x (the Envoy release must match the `github.com/envoyproxy/envoy` Go SDK version in `go.mod`; the standalone image is built on `envoyproxy/envoy:contrib-v1.40.2`)
- OAuth provider (e.g., Keycloak, Auth0, etc.)

### Building the Filter

```bash
# Build the shared object file
make build
```

This will create the filter shared object file in the `dist` directory.

### Running the Example

```bash
# Start the example Envoy configuration
make start

# Access your application through the Envoy proxy
curl http://localhost:8080/your-endpoint
```

## Configuration

### Provider Configuration

Providers are declared in a top-level `providers` map and referenced by name in each cluster. A `default_provider` is used for any cluster without an explicit `provider` field, and for legacy single-provider configs that omit the `providers` map entirely.

```yaml
plugin_config:
  "@type": type.googleapis.com/xds.type.v3.TypedStruct
  value:
    # --- Multi-provider setup ---
    default_provider: keycloak   # fallback when cluster has no 'provider' field

    providers:
      keycloak:
        issuer_url: "https://keycloak.example.com/realms/myrealm"
        client_id: "my-client"
        client_secret: "my-secret"
        redirect_url: "/oauth/callback"
        scopes: ["openid", "profile", "email"]

      google:
        issuer_url: "https://accounts.google.com"
        client_id: "google-client-id"
        client_secret: "google-client-secret"
        redirect_url: "/oauth/callback"
        scopes: ["openid", "profile", "email"]
```

Each provider value supports these fields:

| Field | Required | Description |
|-------|----------|-------------|
| `issuer_url` | yes | OIDC issuer URL; discovery doc fetched from `<issuer_url>/.well-known/openid-configuration` |
| `client_id` | yes | OAuth client ID |
| `client_secret` | yes | OAuth client secret |
| `redirect_url` | yes | Callback path registered with the provider (e.g. `/oauth/callback`) |
| `scopes` | no | Additional scopes (default `openid profile email`) |
| `allowed_users` | no | Lowercased usernames or emails granted access to all clusters served by this provider (OR-grant). Use `["*"]` to permit any authenticated user from this provider. |

#### Legacy single-provider format (backward compatible)

Configs without a `providers` map continue to work. The top-level `issuer_url`, `client_id`, `client_secret`, `redirect_url`, and `scopes` fields are automatically treated as a provider named `default`:

```yaml
value:
  issuer_url: "https://your-provider.com"
  client_id: "your-client-id"
  client_secret: "your-client-secret"
  redirect_url: "/oauth/callback"
  scopes: ["openid", "profile", "email"]
```

### Envoy Filter Configuration

Full plugin config with all options:

```yaml
http_filters:
- name: envoy.filters.http.golang
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.golang.v3alpha.Config
    library_id: gateway-auth
    library_path: "/app/go-envoy-oauth.so"
    plugin_name: gateway-auth
    plugin_config:
      "@type": type.googleapis.com/xds.type.v3.TypedStruct
      value:
        # Provider registry
        default_provider: keycloak
        providers:
          keycloak:
            issuer_url: "https://keycloak.example.com/realms/myrealm"
            client_id: "my-client"
            client_secret: "my-secret"
            redirect_url: "/oauth/callback"
            scopes: ["openid", "profile", "email"]

        # Session configuration
        session_cookie_name: "session"
        session_max_age: 86400  # 24 hours in seconds
        session_path: "/"
        session_domain: "localhost"
        session_secure: true
        session_http_only: true
        session_same_site: "Lax"

        # Header configuration
        user_id_header_name: "X-User-ID"
        user_email_header_name: "X-User-Email"
        user_username_header_name: "X-User-Username"
        auth_provider_header_name: "X-Auth-Provider"  # verified provider key on downstream requests

        # Identity headers stripped from inbound requests to prevent spoofing.
        # auth_provider_header_name is always enforced here regardless of this list.
        remove_headers:
          - "X-User-ID"
          - "X-User-Email"
          - "X-User-Username"
          - "X-Auth-Provider"

        # Optional features
        enable_api_key: false       # Enable API key generation
        enable_bearer_token: true   # Enable bearer token authentication

        # Global paths excluded from authentication
        exclude_paths: ["/health"]

        # Cluster-specific configurations
        clusters:
          keycloak_service_cluster:
            provider: keycloak       # routes this cluster through the keycloak provider
          google_service_cluster:
            provider: google
            add_token: true
          public_api_cluster:
            exclude: true
```

**Unreleased**

- API keys (offline tokens) are also accepted as `Authorization: Bearer <key>`, besides `api-key`, `x-api-key` and `?auth-api-key=`. The gateway recognises the key by its `typ: Offline` claim, exchanges it like the other forms and does not check it against the JWKS; a failed exchange answers `401` (`302` to login for browser navigations). The `Authorization` form is checked first, so a client can send its upstream's own `api-key`/`x-api-key` alongside it. MCP paths and WebSocket upgrades do not accept API keys: there a key in `Authorization` is checked as a JWT and gets `401`.
- New cluster option `upstream_oauth_paths`: exact `/oauth/` paths that go to the cluster's upstream through its normal auth flow instead of the gateway, for apps that sign in at `/oauth/authorize` and `/oauth/token` (Mastodon). See [Upstream OAuth paths](#upstream-oauth-paths).
- WebSocket upgrades to the gateway's own `/oauth/` paths are handled like any other request to that path: `websocket_exclude_paths` and WebSocket auth no longer apply there, so `websocket_exclude_paths: ["/"]` does not open them. Earlier, such an upgrade could reach the upstream unauthenticated or, with a valid session, go upstream instead of to the gateway.
- Upstreams no longer receive the consumed API key. After a successful exchange on an authenticated route the gateway removes the `api-key`/`x-api-key` header holding the key and the `auth-api-key` query parameter (also with `redirect=false`); the upstream gets only the access token. Excluded paths forward the key unchanged, and so do MCP paths and WebSocket upgrades for an `api-key`/`x-api-key`/query key, which they ignore. When the exchange of an `api-key`/`x-api-key`/query key fails, the key is left in place and the request goes on to the other auth modes. Only a key taken from the query sets a session cookie and redirects; a key sent in a header is forwarded even when the URL also has an `auth-api-key` parameter.

**Changes in 1.1.0**

Security fixes from the October 2026 audit (Gitea issues #3, #8, #10–#13). They change behavior operators can see:

- `skip_auth_header_name` was removed; the key is ignored with a warning. Use cluster `exclude` or `exclude_paths` for trusted bypass.
- `exclude_paths` has no default. Earlier versions excluded `/health` on every cluster; list it explicitly where a backend needs it.
- Exclusions are plain prefixes on the path without its query string, so `/health` also matches `/healthz`; end an entry with `/` to limit it to a path segment. A path with `.`/`..` segments, `//`, `;`, `\`, `%25` or encoded `.`, `/`, `\`, `;` never matches an exclusion.
- The xDS-generated listener normalizes paths before routing and before the filter runs: dot-segments are resolved, `//` is merged and `%2F`/`%5C` are unescaped with a redirect. Set `listener.keep_encoded_slashes: true` for backends that need encoded slashes; dot-segments are still resolved, but route matching then sees the raw slashes.
- Bearer access tokens must be issued to this gateway's client: `azp` or `aud` has to contain `client_id`. Tokens minted for other clients in the realm (including service accounts) are rejected unless an audience mapper adds `client_id`.
- The welcome page's `home-url` accepts only a same-origin path (an absolute URL on the request's own host is reduced to its path). Anything else falls back to `/`.
- A login must finish in the browser that started it. `/oauth/login` and `/oauth/offline` set a short-lived `oauth_state_*` cookie (HttpOnly, SameSite=Lax, path `/oauth/callback` or `/oauth/offline-callback`, `Domain` = `session_domain` when set) holding a random secret; the callback requires it. Without it, `/oauth/callback` restarts the login once and then answers `400`; `/oauth/offline-callback` answers `400`. The callback must therefore be served on the host where the login started (or within `session_domain`).
- The API-key (offline) flow uses PKCE.
- `X-Forwarded-Host` is ignored. The callback URL, the post-logout URL and the cookie domain come from the request's `:authority`/`Host`. If a proxy in front of Envoy rewrites `Host`, make it keep the original host, or set an absolute `redirect_url` and `session_domain`.
- WebSocket upgrades revalidate and refresh the session with the identity provider the same way HTTP requests do: when the session's access token is about to expire. A revoked or disabled user therefore loses access, with `401` on the upgrade, within one access-token lifetime (Keycloak's default is 5 minutes).
- The xDS server listens on `127.0.0.1` by default (`--listen`), and Envoy's admin API moved to `127.0.0.1:9902`; port `9901` serves only `GET /stats/prometheus` and `GET /ready`.

#### Cluster Configuration Options

The `clusters` section maps Envoy cluster names to per-cluster auth settings.

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `provider` | string | `default_provider` | Named provider to use for this cluster |
| `exclude` | boolean | false | Bypass authentication for all requests to this cluster |
| `exclude_paths` | string[] | [] | Paths to exclude from authentication within this cluster |
| `add_token` | boolean | false | Add `Authorization: Bearer <token>` header to upstream requests |
| `allowed_users` | string[] | [] | Usernames permitted to access this cluster (matched against `preferred_username` claim, case-insensitive). Use `["*"]` to allow any authenticated user. If empty, the user must match the resolved provider's `allowed_users` to be permitted, otherwise access is denied. |
| `mcp` | object | - | Guard `mcp.path` as an OAuth protected resource for MCP clients; see [MCP resource server](#mcp-resource-server) |
| `upstream_oauth_paths` | string[] | [] | Exact paths under `/oauth/` that go to this cluster's upstream instead of the gateway; see [Upstream OAuth paths](#upstream-oauth-paths) |

#### MCP resource server

A cluster with an `mcp` block acts as an OAuth 2.0 resource server for an MCP (Model Context Protocol) endpoint. MCP clients such as Claude Code, claude.ai and ChatGPT discover the authorization server from the gateway and sign in with it directly.

```yaml
clusters:
  romanian_pack:
    provider: keycloak
    allowed_users: ["*"]
    mcp:
      path: /mcp
      resource: https://romanian.example.com/mcp
      scopes: [openid, profile]   # optional
```

- `resource` must be an absolute `https` URL with a canonical path (no percent-encoding, `//`, `;`, `\` or dot-segments) and no query; `path` must equal that path.
- `GET /.well-known/oauth-protected-resource/mcp` (the RFC 9728 path built from `resource`) answers without authentication with `{"resource", "authorization_servers": [<provider issuer_url>], "bearer_methods_supported": ["header"]}`, plus `"scopes_supported": [...]` in config order when `scopes` is set.
- `scopes` (optional) tells MCP clients which scopes to request: it is published as `scopes_supported` and as `scope="openid profile"` in both `401` challenges. Without it, clients such as claude.ai request every scope the authorization server lists, and Keycloak refuses the whole request with `Invalid scopes` unless each one is assigned to the client. The gateway does not check the token's `scope` claim; the list is only a hint. Each entry must be an RFC 6749 scope token, without duplicates.
- On Keycloak, every listed scope must be assigned to the MCP client (Default or Optional), or Keycloak answers `Invalid scopes`. Use `openid profile`: `profile` gives `preferred_username`, and `sub` comes from the client's Default `basic` scope without a request. Do not list `offline_access`: the MCP authorization spec says resource servers SHOULD NOT, because a refresh token is not a resource requirement. Clients add it themselves when the authorization server lists it (Claude does with Keycloak), so keep it assigned to the client as an Optional scope.
- A path that starts with `path` but has `;`, `//`, `\`, dot-segments or encoded separators (for example `/mcp/..;/admin`) is answered `400` and never forwarded.
- On `path` and below, only `Authorization: Bearer` is accepted. Session cookies and API keys are not consulted, and the gateway never redirects. An API key sent as `Authorization: Bearer` is checked as a JWT and rejected with `401`. `exclude_paths` cannot open this path.
- The token must be signed by the cluster's provider, unexpired, and its `aud` must contain `resource`. Its `azp` may be any client of the realm, so one public client per resource with an audience mapper is enough.
- `allowed_users` applies as usual and defaults to deny, so set it (for example `["*"]`). The token needs a `preferred_username` claim.
- The token needs a `sub` claim; the user ID passed upstream is built from it. On Keycloak 25 and later, `sub` comes from the `basic` client scope, so assign `basic` to the MCP client as a Default scope. Without it every token is rejected with `error_description="token has no sub claim"`.

| Case | Status | `WWW-Authenticate` |
|---|---|---|
| ambiguous path under `path` | 400 | none |
| no bearer token | 401 | `Bearer resource_metadata="https://<host>/.well-known/oauth-protected-resource/mcp"`, plus `, scope="<scopes>"` when `scopes` is set |
| invalid, expired or wrong `aud`, no `sub` | 401 | the same plus `, error="invalid_token", error_description="<reason>"` |
| user not in `allowed_users` | 403 | none |
| provider down | 503 | none |
| valid | forwarded with the usual identity headers | - |

`error_description` names only the class of the failure: `token verification failed` (signature, issuer, expiry or `aud`), `token claims could not be decoded`, or `token has no sub claim`.

Every refused request on the MCP path logs one `MCP request rejected` line: at Info for a request without a token (the normal first step of the sign-in), at Warn otherwise. Its fields are `host`, `path`, `status`, `reason` (`no_token`, `verify_failed`, `claims_decode`, `no_subject`, `user_not_allowed`, `ambiguous_path`, `provider_down`), `error`, and the token's `azp`, `iss` and `aud` when they are known. The token itself and other claims are never logged. Read them with `docker logs envoy 2>&1 | grep "MCP request rejected"`.

The metadata URL is built from `resource`, never from request headers. With the xDS server, the client must use `prefix: /` (the default) so the well-known path routes to it, and the host of `resource` must be one of the entries in the client's `domain` list (ports ignored, `*` and `*.suffix` match).

#### Upstream OAuth paths

The gateway serves everything under `/oauth/` itself and answers `404 Unknown OAuth endpoint` for paths it does not know. Some upstreams have their own endpoints there. Mastodon apps such as Ice Cubes sign in with `GET /oauth/authorize`, `POST /oauth/token` and `POST /oauth/revoke` at the root of the host. `upstream_oauth_paths` lists such paths for a cluster:

```yaml
clusters:
  trimnews:
    provider: keycloak
    allowed_users: ["*"]
    upstream_oauth_paths: [/oauth/authorize, /oauth/token, /oauth/revoke]
    exclude_paths: [/oauth/token, /oauth/revoke]
```

- A listed path is an ordinary path of the cluster. Exclusions apply to it; otherwise the session, bearer and API-key checks run, the user headers are set and the request goes upstream. In the example, `/oauth/authorize` needs a gateway login (a browser is redirected to `/oauth/login` and back, other clients get `401`), and the app's token requests pass without one.
- Matching is exact on the path without its query: `/oauth/authorize?client_id=x` matches, `/oauth/authorize/` and `/oauth/authorizeX` do not. A path with `.`/`..` segments, `//`, `;`, `\` or percent-encoding never matches and stays with the gateway.
- Every other `/oauth/` path behaves as before. Exclusions under `/oauth/` (cluster `exclude_paths`, global `exclude_paths`, cluster `exclude: true`) apply only to listed paths, so `exclude_paths: ["/oauth/"]` does not open the gateway's endpoints. The same holds for WebSocket upgrades: `websocket_exclude_paths` and WebSocket auth apply only to listed paths, and an upgrade to any other `/oauth/` path is handled by the gateway like a plain request.
- Each entry must start with `/oauth/`, be longer than `/oauth/`, contain no `?`, `#` or `%`, have no ambiguous segments and appear once. Listing one of the gateway's own endpoints (`/oauth/login`, `/oauth/callback`, `/oauth/logout`, `/oauth/welcome`, `/oauth/user`, `/oauth/consent`, `/oauth/offline`, `/oauth/offline-callback`, `/oauth/access-denied`, `/oauth/llms.txt` even when `enable_llms_txt` is off, anything under `/oauth/assets/`) fails the config load.
- A per-route config can add entries to a cluster's list but cannot remove the parent's.

With the xDS server, set `upstream_oauth_paths` on the client; the client must use `prefix: /` so `/oauth/` requests route to it.

### Provider Health

Each provider tracks independent health state. A provider whose OIDC discovery fails at startup is registered as `down` and immediately returns 503 for all requests — other providers continue serving normally.

Down providers **self-heal without a config reload**. A background goroutine retries OIDC discovery with exponential backoff (5 s → 5 min, ±20% jitter). On success the provider is atomically promoted to `ready` and the JWKS refresh loop starts. This resolves the common startup race where the IdP itself sits behind Envoy and is not yet reachable when the filter initializes.

After startup, a background goroutine per provider refreshes JWKS with exponential backoff:

| State | Meaning | Requests |
|-------|---------|---------|
| `ready` | Last JWKS refresh succeeded | Served normally |
| `degraded` | One or more consecutive failures, last-known-good JWKS still valid | Served normally |
| `down` | Startup discovery failed, OR stale threshold exceeded; recovery retried in background | 503 returned |

**Prometheus metrics:**

```
envoy_oauth_idp_state{idp="keycloak", state="ready"}    1
envoy_oauth_idp_state{idp="keycloak", state="degraded"} 0
envoy_oauth_idp_state{idp="keycloak", state="down"}     0
envoy_oauth_idp_up{idp="keycloak"}                      1
```

The `idp` label matches the provider name from the `providers` map.

### OIDC Provider Setup

You'll need to register the callback URL with your OIDC provider:
- **Redirect URI**: `https://your-domain.com/oauth/callback`
- **Scopes**: `openid profile email` (plus any custom scopes)
- **Grant type**: Authorization Code (PKCE is always enabled)

## Environment Variables

The filter supports the following environment variables:

| Variable | Default | Description |
|----------|---------|-------------|
| `LOG_LEVEL` | INFO | Logging level (DEBUG, INFO, WARN, ERROR) |
| `ACCESS_LOG` | - | Access log format (plain, json) |
| `METRICS_PORT` | (disabled) | Port for Prometheus metrics endpoint. If unset, metrics server is disabled. |

**Metrics Endpoint:**

When `METRICS_PORT` is set (e.g., `9102`), the filter exposes a `/metrics` endpoint with:
- Go runtime metrics (`go_goroutines`, `go_memstats_*`)
- Process metrics (`process_cpu_seconds_total`, `process_resident_memory_bytes`)

Example:
```bash
curl http://localhost:9102/metrics
```

**Breaking change:** The top-level `super_users` config field has been removed. Configs that still include `super_users:` will have those entries silently ignored — affected users will be denied access. Migrate by moving usernames into the `allowed_users` field of the relevant provider entry (for OR-grant access across all clusters) or the cluster's `allowed_users` field.

**Breaking change (Phase 04):** The `idp` Prometheus label on OAuth metrics
(`envoy_oauth_login_total`, `envoy_oauth_logout_total`, `envoy_oauth_session_*`,
`envoy_oauth_token_validation_*`, `envoy_oauth_callback_duration_seconds_*`)
now carries the provider registry key from the `providers` config map
(e.g., `keycloak`, `google`) instead of the issuer hostname (e.g.,
`keycloak.example.com`). Update any Grafana dashboards or Prometheus alert
rules that filter on the old hostname values.

## Authentication Flow

1. **Initial Request**: User accesses a protected resource
2. **Session Check**: Filter checks for valid session cookie
3. **Authentication**:
   - If no valid session, redirects to OAuth provider
   - User authenticates with provider
   - Provider redirects back to callback URL
4. **Session Creation**: Filter creates session and sets cookie
5. **Request Processing**: Filter adds user info to headers and forwards request

## Session Management

The filter provides configurable session management with:
- Secure cookie settings
- Session expiration
- Token refresh support
- Configurable cookie attributes (domain, path, secure, etc.)

## Development

### Project Structure

- `filter/` - Envoy filter implementation
- `oauth/` - OAuth handler implementation
- `session/` - Session management
- `config/` - Configuration types and parsing
- `example/` - Example configurations

### Testing

```bash
# Run tests
make test

# Run tests with coverage
make test-coverage
```

## License

MIT

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.
