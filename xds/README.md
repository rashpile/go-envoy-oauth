# XDS Server for go-envoy-oauth

This is an xDS control plane server that dynamically configures Envoy with OAuth authentication using the go-envoy-oauth plugin.

## Features

- Dynamic configuration via xDS v3 protocol
- Serves CDS, EDS, LDS, and RDS resources
- File-based configuration with hot reload
- Integrates with existing go-envoy-oauth plugin

## Directory Structure

```
xds/
├── app/
│   ├── main.go           # Entry point
│   ├── server.go         # XDS server implementation
│   ├── config.go         # Config parser for gateway-auth.yaml
│   └── resources.go      # XDS resource builders
├── envoy-xds.yaml        # Envoy bootstrap config
├── gateway-auth.yaml     # OAuth & routing configuration
├── run.sh                # Build and run script
└── README.md             # This file
```

## Configuration

Edit `gateway-auth.yaml` to configure OAuth settings, listener, and backend clients.

### Complete Configuration Example

```yaml
plugin:
  library_path: /app/go-envoy-oauth.so

listener:
  address: 0.0.0.0
  port: 8080
  tls_port: 8443  # Optional, for HTTPS

default_provider: keycloak
providers:
  keycloak:
    issuer_url: "${OIDC_ISSUER_URL}"
    client_id: "${OIDC_CLIENT_ID}"
    client_secret: "${OIDC_CLIENT_SECRET}"
    redirect_url: "/oauth/callback"
    scopes: ["openid", "profile", "email"]

# Legacy single-provider format (still supported):
# oauth:
#   issuer_url: "https://your-idp.example.com"
#   client_id: "your-client-id"
#   client_secret: "your-client-secret"

  # Session configuration
  session_cookie_name: "session"
  session_max_age: 86400  # 24 hours in seconds
  session_path: "/"
  session_secure: true
  session_http_only: true
  session_same_site: "Lax"

  # Optional features
  enable_api_key: false       # Enable API key generation
  enable_bearer_token: true   # Enable bearer token authentication

clients:
  - id: backend_service       # Required: Unique cluster identifier
    address: api.example.com  # Required: Backend hostname/IP
    port: 443                 # Default: 8080
    ssl: true                 # Default: false - Use SSL for upstream
    domain: "app.example.com" # Optional: Route specific domain to this client
    prefix: /api              # Default: "/" - Path prefix for routing
    exclude: false            # Default: false - Bypass authentication
    exclude_paths:            # Optional: Specific paths to exclude
      - /health
      - /metrics
    host_rewrite: "api.example.com"  # Optional: Rewrite Host header
    prefix_rewrite: "/v2"     # Optional: Rewrite path prefix for upstream
    add_token: true           # Default: false - Add Authorization header
    cluster_idle_timeout: "300s"     # Optional: Connection idle timeout
    route_timeout: "15s"      # Optional: Per-route timeout
    request_headers:          # Optional: Headers added to every upstream request
      X-Service-Token: "${BACKEND_SERVICE_TOKEN}"

    # SSO injection (optional)
    sso_injection: true
    sso_appurl: "https://app.example.com"
    sso_appname: "My Application"
```

### Configuration Sections

#### Plugin Configuration

| Field | Required | Default | Description |
|-------|----------|---------|-------------|
| `library_path` | No | `/app/go-envoy-oauth.so` | Path to the filter shared object file |

#### Listener Configuration

| Field | Required | Default | Description |
|-------|----------|---------|-------------|
| `address` | No | `0.0.0.0` | Listener address |
| `port` | No | `8080` | HTTP listener port |
| `tls_port` | No | - | HTTPS listener port (enables TLS when set) |
| `keep_encoded_slashes` | No | `false` | Pass `//` and `%2F`/`%5C` through unchanged instead of merging/unescaping them. Only for backends that need encoded slashes |

#### Provider Configuration (Multi-Provider)

| Field | Required | Default | Description |
|-------|----------|---------|-------------|
| `default_provider` | No | - | Fallback provider name for clients without an explicit `provider` field |
| `providers` | No | - | Map of named provider configs. Each entry: `issuer_url`, `client_id`, `client_secret`, `redirect_url`, `scopes`, `allowed_users` |

The legacy `oauth:` block (single flat config) is still supported and treated as a provider named `default`.

#### Environment Variable Substitution

`gateway-auth.yaml` supports `${VAR}` substitution from the process environment. Variables are expanded before YAML parsing, making it safe to inject secrets at runtime:

```yaml
providers:
  keycloak:
    client_secret: "${OIDC_CLIENT_SECRET}"
```

Unset variables expand to an empty string, except in `request_headers`: there a variable that is unset or empty is a config error (see [Upstream Request Headers](#upstream-request-headers)).

Both `${VAR}` and `$VAR` are expanded. A `$` followed by a letter, digit, `_`, `{` or one of `$*#@!?-` starts a variable and cannot be escaped: `$foo`, `$1` and `$$` are all treated as variables, and in `request_headers` they fail the load unless the variable is set. A `$` at the end of a value or before any other character stays literal, so `10$` and `a$ b` stay as written. A malformed `${}` is removed, and a `${` without a closing `}` swallows the text up to the next `}` in the file; neither is reported as an error.

When an enabled client has `request_headers`, the server also parses the file before expansion to find the variable names. An unquoted `${VAR}` inside a flow collection (`[ ]` or `{ }`) does not parse there, so quote it.

#### OAuth Session Configuration

| Field | Required | Default | Description |
|-------|----------|---------|-------------|
| `session_cookie_name` | No | `session` | Session cookie name |
| `session_max_age` | No | `86400` | Session expiration in seconds |
| `session_path` | No | `/` | Cookie path |
| `session_secure` | No | `true` | Secure cookie flag |
| `session_http_only` | No | `true` | HttpOnly cookie flag |
| `session_same_site` | No | `Lax` | SameSite cookie attribute |
| `enable_api_key` | No | `false` | Enable API key generation feature |
| `enable_bearer_token` | No | `true` | Enable bearer token authentication |

#### Client Configuration

Each client in the `clients` array represents a backend service cluster.

| Field | Required | Default | Description |
|-------|----------|---------|-------------|
| `id` | Yes | - | Unique identifier for the Envoy cluster. `xds_cluster` and `envoy_admin_loopback` are reserved (static bootstrap clusters) |
| `description` | No | - | Free-form text describing this client. Operator-facing only — not sent to Envoy or the filter |
| `enabled` | No | `true` | Set to `false` to keep the client entry in YAML history but skip it during xDS generation (no cluster, no route, no filter config) |
| `address` | Yes | - | Backend service hostname or IP |
| `port` | No | `8080` | Backend service port |
| `ssl` | No | `false` | Use SSL/TLS for upstream connections |
| `tls` | No | `false` | Request Let's Encrypt certificate for this domain |
| `domain` | No | - | Route requests for specific domain(s). Supports comma-separated multiple domains |
| `prefix` | No | `/` | URL path prefix for routing |
| `exclude` | No | `false` | Bypass authentication for all requests to this service |
| `exclude_paths` | No | `[]` | Path prefixes excluded from authentication (query string ignored). Paths with dot-segments or encoded separators never match; see the main README |
| `upstream_oauth_paths` | No | `[]` | Exact paths under `/oauth/` (query ignored) that go to this client's upstream instead of the gateway, for example Mastodon's `/oauth/authorize`, `/oauth/token`, `/oauth/revoke`. They go through the normal auth flow and `exclude_paths`. Requires `prefix: /`. Entries must be longer than `/oauth/`, contain no `?`, `#`, `%`, `//`, `;`, `\` or dot-segments, and appear once. The xDS server does not check the gateway's own endpoints (`/oauth/login` and the others); the filter rejects them, so Envoy refuses the update. See [Upstream OAuth paths](../README.md#upstream-oauth-paths) |
| `host_rewrite` | No | - | Rewrite the Host header for upstream requests |
| `prefix_rewrite` | No | - | Rewrite path prefix for upstream requests (see [Path Rewriting](#path-rewriting)) |
| `provider` | No | `default_provider` | Named provider to use for this client |
| `allowed_users` | No | `[]` | Usernames permitted to access this client (matched against `preferred_username` claim, case-insensitive). Use `["*"]` to allow any authenticated user. If empty, the user must match the resolved provider's `allowed_users` to be permitted, otherwise access is denied. |
| `add_token` | No | `false` | Add `Authorization: Bearer <token>` header to upstream |
| `request_headers` | No | - | Map of header name to value, added to every request forwarded to this client's upstream and replacing an inbound header of the same name. Values may reference `${VAR}`; an unset or empty variable fails the config load. See [Upstream Request Headers](#upstream-request-headers) |
| `mcp` | No | - | `{path, resource, scopes}`: guard `path` as an OAuth protected resource for MCP clients (bearer-only, `aud` must contain `resource`, RFC 9728 metadata served without auth). Requires `prefix: /`, no `exclude`, the host of `resource` among the `domain` entries, a canonical `resource` path (no percent-encoding, `//`, `;`, `\` or dot-segments), and `path` equal to that path. Optional `scopes` (RFC 6749 scope tokens, no duplicates) are published as `scopes_supported` and in the `401` `scope` parameter, not enforced; on Keycloak each must be assigned to the MCP client. See [MCP resource server](../README.md#mcp-resource-server) |
| `cluster_idle_timeout` | No | - | Connection idle timeout (e.g., `300s`) |
| `route_timeout` | No | - | Request timeout for this route (e.g., `15s`) |
| `sso_injection` | No | `false` | Inject this app into SSO portal |
| `sso_appurl` | No | - | Application URL for SSO portal |
| `sso_appname` | No | - | Display name in SSO portal |

### Multi-Domain Routing Example

```yaml
clients:
  # Route multiple domains to the same backend
  - id: web_app
    address: web-backend
    port: 8080
    domain: "app.example.com,www.example.com"
    prefix: /
    sso_injection: true
    sso_appurl: "https://app.example.com"
    sso_appname: "Web App"

  # Domain-specific API routing
  - id: api_service
    address: api-backend
    port: 9000
    domain: "api.example.com"
    prefix: /v1
    add_token: true
    route_timeout: "30s"

  # Public service without authentication
  - id: public_site
    address: public-backend
    port: 8080
    domain: "public.example.com"
    exclude: true
```

### Disabling Clients

Set `enabled: false` on a client to keep its YAML block in the file (preserving
configuration history) while having the xDS server skip it entirely. A disabled
client produces no cluster, no route, no per-cluster filter config, and no TLS
certificate request — Envoy never sees it. Flip the flag back to `true` (or
remove it) to re-enable the client; the xDS server applies the change on the
next config reload, with no restart required.

The `description` field is free-form operator-facing metadata. It is read by
the YAML parser but never propagated to Envoy or the filter, so it is safe to
use for context such as ownership, migration status, or rollback notes.

```yaml
clients:
  - id: legacy_api
    description: "v1 of the auth API; kept for rollback during the v2 migration"
    address: legacy-backend
    port: 8080
    domain: "legacy.example.com"
    enabled: false   # kept for history; Envoy ignores this client
```

`enabled` and `exclude` are independent: `exclude: true` bypasses
authentication while still routing the client; `enabled: false` removes the
client from the gateway entirely.

### Upstream Request Headers

`request_headers` sets headers on every request Envoy forwards to a client's
upstream. Use it when the upstream expects a static credential of its own:

```yaml
clients:
  - id: go-ask
    address: 10.0.0.2
    port: 8080
    domain: "ask.example.com"
    request_headers:
      Authorization: "Bearer ${GO_ASK_TOKEN}"
```

- Each header replaces an inbound header of the same name. Envoy's router sets
  it after the OAuth filter has run, so it also replaces a header the filter set.
- Values are literal. Envoy reads a header value as a format string, so the xDS
  server writes every `%` as `%%` and the upstream receives the value unchanged.
  Envoy format specifiers such as `%REQ(...)%` are not available.
- The headers go on every route of the client: each `domain`, the catch-all
  route of a client without `domain`, WebSocket upgrades, the `mcp` path,
  `exclude_paths` and clients with `exclude: true`. Anonymous requests to an
  `exclude: true` client or an `exclude_paths` path reach the upstream carrying
  the configured secret.
- A configured `Authorization` replaces the token the filter would forward: the
  access token it injects for API-key requests, and the caller's own Bearer
  token on bearer-token requests and `mcp` paths. The upstream still gets the
  user's identity in `X-User-ID`, `X-User-Email` and `X-User`. `Authorization`
  together with `add_token: true` is a config error, since both set
  `Authorization`.
- A variable referenced in a value that is unset or empty fails the load, so
  the upstream never receives `Bearer ` with nothing after it:
  `client "go-ask": request_headers "Authorization" references GO_ASK_TOKEN, which is unset or empty`.
  On a hot reload the xDS server logs the error and keeps serving the previous
  config; at startup it exits. Disabled clients are not checked.
- Rejected names: pseudo-headers (`:path`, `:authority`, ...), `host` (use
  `host_rewrite`), anything that is not an RFC 7230 token, two names that differ
  only in case, the identity headers the filter sets (`X-User-ID`,
  `X-User-Email`, `X-User`, `X-User-Username`, `X-Auth-Provider`) and framing or
  hop-by-hop headers (`Content-Length`, `Transfer-Encoding`, `Connection`,
  `Upgrade`, `TE`, `Keep-Alive`, `Proxy-Connection`). Names are matched
  case-insensitively. Values must be non-empty and contain no control
  characters other than tab.
- Envoy's `config_dump` shows the expanded value. The admin API that serves it
  listens on `127.0.0.1:9902` only.
- Variables are substituted into the YAML text before it is parsed, as
  everywhere else in the file. A secret containing `"` or `\` inside a
  double-quoted scalar changes meaning or breaks parsing. A single-quoted
  scalar (`'Bearer ${GO_ASK_TOKEN}'`) takes both literally but breaks on `'`.

### Path Rewriting

The `prefix_rewrite` option allows you to rewrite the request path before forwarding to the upstream service. This is useful when the external path structure differs from the internal service paths.

#### How It Works

Path rewriting uses regex substitution to transform incoming request paths:
- The `prefix` defines what paths to match
- The `prefix_rewrite` defines the new prefix for upstream requests

#### Examples

**Example 1: Rewrite to different path**
```yaml
clients:
  - id: api_v1
    address: backend
    port: 8080
    prefix: /api
    prefix_rewrite: /v1
```
- Request: `/api/users` → Upstream: `/v1/users`
- Request: `/api/posts/123` → Upstream: `/v1/posts/123`

**Example 2: Strip prefix completely**
```yaml
clients:
  - id: echo_service
    address: http-echo
    port: 8080
    prefix: /echo
    prefix_rewrite: /
```
- Request: `/echo/test` → Upstream: `/test`
- Request: `/echo/foo/bar` → Upstream: `/foo/bar`

**Example 3: Rewrite for legacy API paths**
```yaml
clients:
  - id: legacy_api
    address: old-service
    port: 9000
    prefix: /new-api
    prefix_rewrite: /api/v2
```
- Request: `/new-api/resource` → Upstream: `/api/v2/resource`

**Example 4: Combine with host rewrite**
```yaml
clients:
  - id: external_service
    address: internal-backend
    port: 8080
    domain: "api.example.com"
    prefix: /external
    prefix_rewrite: /internal
    host_rewrite: "internal.service.local"
```
- Request to `api.example.com/external/data`
- Upstream receives: Host: `internal.service.local`, Path: `/internal/data`

## Building and Running

### Build XDS Server
```bash
go build -o xds-server ./app
```

### Run XDS Server
```bash
./xds-server --config=gateway-auth.yaml --port=18000
```

The server listens on `127.0.0.1` by default. The config it serves contains provider client secrets and TLS private keys, and the gRPC endpoint has no authentication, so only pass `--listen` with a non-loopback address when Envoy runs on another host and the network between them is trusted.

| Flag | Default | Description |
|------|---------|-------------|
| `--config` | `xds/gateway-auth.yaml` | Gateway configuration file |
| `--template` | (none) | Optional Envoy template file |
| `--port` | `18000` | xDS gRPC port |
| `--listen` | `127.0.0.1` | xDS listen address |

Or use the provided script:
```bash
./run.sh
```

### Run Envoy with XDS
```bash
envoy -c envoy-xds.yaml
```

Or with Docker:
```bash
docker run --network host -v $(pwd):/app -v $(pwd)/../:/plugin \
  envoyproxy/envoy:contrib-v1.40.2 \
  -c /app/envoy-xds.yaml
```

`envoy-xds.yaml` points at the xDS server on `127.0.0.1:18000`, so Envoy needs the host network (or the same container, as in the standalone image). To run the two in separate containers, change the `xds_cluster` address in `envoy-xds.yaml` and start the server with `--listen <addr>` on a private network.

The bootstrap's admin API listens on `127.0.0.1:9902` only. Port `9901` serves only `GET /stats/prometheus` and `GET /ready`.

## Testing

1. Start the XDS server:
   ```bash
   ./run.sh
   ```

2. In another terminal, start Envoy:
   ```bash
   envoy -c envoy-xds.yaml
   ```

3. Verify resources are loaded:
   ```bash
   curl localhost:9902/clusters
   curl localhost:9902/config_dump
   ```

4. Test OAuth flow:
   ```bash
   curl localhost:8080
   # Should redirect to OAuth provider
   ```

## Hot Reload

The XDS server watches `gateway-auth.yaml` for changes. When you modify the file, it automatically:
1. Reloads the configuration
2. Generates new xDS resources
3. Updates Envoy without restart

## Troubleshooting

- Check XDS server logs for configuration errors
- Use Envoy admin interface to inspect loaded configuration. It listens on `127.0.0.1:9902` only (in the standalone image: `docker exec <container>` first). Port `9901` serves only `GET /stats/prometheus` and `GET /ready`, so Prometheus and health checks keep working without exposing `config_dump` (which contains client secrets) or the admin endpoints that stop Envoy
- Verify the OAuth plugin (.so file) path is correct
- Ensure all required OAuth fields are configured

## Dependencies

- Go 1.27+
- Envoy v1.40.x (contrib build; must match the Go SDK version pinned in the parent `go.mod`)
- go-envoy-oauth plugin (built from parent project)