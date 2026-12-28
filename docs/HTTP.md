# HTTP transport

By default the server speaks MCP over stdio: each user runs their own copy
with their own VinylDNS keys. With `VINYLDNS_MCP_TRANSPORT=http` it instead
serves MCP's [streamable HTTP transport](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports#streamable-http),
so one server can serve a team:

- **Every request carries the caller's own VinylDNS keys.** The server holds
  no keys of its own, and every VinylDNS call is signed with the caller's
  keys. VinylDNS permissions, ACLs and the audit history therefore stay
  per person.
- **Each user's plans, sessions and confirmations are private.** No user can
  see, confirm or discard another user's plans, or use another user's
  session.
- **TLS is built in.** Any address other than loopback requires a
  certificate.

Use stdio when one person uses one client on their own machine. Use HTTP when
several people or agents should share one server, or when the client cannot
start local programs.

## Quick start (one machine)

```sh
VINYLDNS_API_URL=https://vinyldns-api.example.com \
VINYLDNS_MCP_TRANSPORT=http \
vinyldns-mcp
# listening on http://127.0.0.1:8765/mcp
```

Then point the client at `http://127.0.0.1:8765/mcp` and give it two
headers:

```json
{
  "mcpServers": {
    "vinyldns": {
      "type": "http",
      "url": "http://127.0.0.1:8765/mcp",
      "headers": {
        "X-VinylDNS-Access-Key": "your-access-key",
        "X-VinylDNS-Secret-Key": "your-secret-key"
      }
    }
  }
}
```

The configuration format differs between clients. What every client needs is
the URL and the two headers. `VINYLDNS_ACCESS_KEY` and `VINYLDNS_SECRET_KEY`
must **not** be set in HTTP mode, and the server refuses to start if they are.

## Serving a team

```sh
VINYLDNS_API_URL=https://vinyldns-api.example.com
VINYLDNS_MCP_TRANSPORT=http
VINYLDNS_MCP_HTTP_BIND=0.0.0.0:8765
VINYLDNS_MCP_HTTP_TLS_CERT=/etc/vinyldns-mcp/tls/fullchain.pem
VINYLDNS_MCP_HTTP_TLS_KEY=/etc/vinyldns-mcp/tls/key.pem      # chmod 600
VINYLDNS_MCP_HTTP_ALLOWED_HOSTS=mcp-dns.example.com
VINYLDNS_MCP_ENABLE_WRITES=true
VINYLDNS_MCP_CONFIRMATION=elicit
```

The server refuses to start if any of these is wrong:

- A bind address other than loopback needs both TLS files and
  `ALLOWED_HOSTS`.
- The API URL must be `https://` unless the API is on loopback.
- HTTP settings are refused in stdio mode, and so are unknown
  `VINYLDNS_MCP_HTTP_*` names (a typo cannot silently weaken a setting).
- `VINYLDNS_MCP_CONFIRMATION=token` with writes needs
  `VINYLDNS_MCP_HTTP_ALLOW_TOKEN_CONFIRMATION=unsafe` (see
  [Confirmation](#confirmation)).

Clients then use `https://mcp-dns.example.com:8765/mcp`.

### Behind a reverse proxy

TLS is end to end by design, so put the server directly on the network or
behind a TCP (layer 4) load balancer that passes TLS through. The server uses
the client address for per-client limits and audit logs, so whatever sits in
front decides what that address is:

| In front | What to do |
|---|---|
| Nothing, or a layer 4 load balancer that keeps client addresses (PROXY protocol is not supported) | Nothing. |
| A layer 4 load balancer that does not keep client addresses | List it in `VINYLDNS_MCP_HTTP_TRUSTED_PROXIES`. Otherwise all users count as one client, sharing 64 connections and 20 failed key checks per 5 minutes. When listed, its connections have no per-client limits. |
| An HTTP proxy on the same host | Bind the server to loopback and list the proxy in `TRUSTED_PROXIES`. The client address then comes from `X-Forwarded-For`. |
| A remote HTTP proxy that ends TLS and opens a new TLS connection | List it in `TRUSTED_PROXIES`. Otherwise its `X-Forwarded-For` is ignored, and the server logs a warning about it once a minute. |

## Endpoints

| Path | Methods | Purpose |
|---|---|---|
| `/mcp` | `POST`, `GET`, `DELETE` | MCP. Every request needs the two key headers. |
| `/healthz` | `GET`, `HEAD` | Liveness, with no authentication. `200` while the process serves requests. |
| `/healthz?ready` | `GET`, `HEAD` | Readiness: `200` if VinylDNS's `/status` answers, otherwise `503`. Cached for 5 seconds. |

Any other path gets `404`, and a wrong method gets `405`. Every request,
health checks included, is first checked against `ALLOWED_HOSTS` and
`ALLOWED_ORIGINS`, and a mismatch gets `403`. Browsers always send `Origin`,
so leaving `ALLOWED_ORIGINS` unset refuses every browser request. That
protects a loopback server from DNS rebinding.

## Authentication

Each request must carry:

```
X-VinylDNS-Access-Key: <access key>
X-VinylDNS-Secret-Key: <secret key>
```

The server removes both headers before anything else sees the request.

The first time it sees a pair of keys, the server checks them with VinylDNS by
making one signed request. A pair VinylDNS accepts is cached for
`AUTH_CACHE_SECS` (default 60). Only a hash of the pair is kept, never the
secret itself.

If a tool call later gets an authentication failure from VinylDNS, the keys
are dropped from the cache at once, and the next request is checked again.
That covers revoked keys and locked accounts. An ordinary permission denial
does not drop them.

Every authentication failure gets the same answer: `401` with the body
`{"error":"invalid VinylDNS credentials"}`. That covers missing headers,
malformed or repeated values, a Bearer token, keys VinylDNS rejects, and keys
outside `ALLOWED_ACCESS_KEYS`. The response does not reveal which check
failed. A request that has both keys and an `Authorization: Bearer` header
gets `400`, because it is ambiguous. OAuth is planned as task 56.

Access keys must be 8 to 128 letters and digits, and secrets must be 8 to
128 printable ASCII characters without spaces. To restrict the server to known users, list their access keys in
`ALLOWED_ACCESS_KEYS`: other keys are refused before VinylDNS is ever asked.

## Sessions

A session belongs to the user whose keys created it. Any request that names a
session (`POST`, `GET`, `DELETE`) with different keys gets `404`, exactly as
if the session did not exist.

Plans are kept per user and per session. A plan can only be listed, confirmed
or discarded in the session that made it, with the keys that made it. When a
session ends, by `DELETE` or by idling for `SESSION_IDLE_SECS`, its plans are
removed.

Clients on protocol 2026-07-28 do not use sessions. Their plans belong to the
user, so another client using the same keys can see them.

## Confirmation

How `confirm_change` gets approval matters more when the server is shared.

| Mode | Over HTTP |
|---|---|
| `elicit` (recommended) | The server asks the human through the client's dialog, which the model cannot answer. The server offers MCP protocols up to 2025-11-25 only, because 2026-07-28 has no elicitation (task 53). A client that speaks only 2026-07-28 cannot connect, so it fails at connect time rather than at the first change. |
| `auto` | Elicitation where the client supports it. Otherwise the confirmation is only the client's own approval prompt for `confirm_change`. The server logs a warning at startup. |
| `token` | No dialog at all: whoever holds the token can apply the change. With writes on, this needs `ALLOW_TOKEN_CONFIRMATION=unsafe`. |

While `confirm_change` waits for the user to answer the dialog, it holds one
of that user's tool slots (see below).

## Limits

| Limit | Default | Setting |
|---|---|---|
| Request body | 1 MiB | `MAX_BODY_BYTES` (1 KiB to 1 MiB) |
| Sessions | 100 in total, 10 per user | `MAX_SESSIONS` |
| Requests | 20 per second per user (bursts of 40) | `RATE_LIMIT` |
| Planned changes | 1000 in total, 20 per user | `MAX_PENDING` |
| Tool calls running at once | 64 in total, 8 per user (DNS tools 8 / 2; `wait_for_change` 32 / 4) | – |
| Connections | 1024 in total, 64 per client address | – |
| Idle connection | HTTP/2: closed after 60 s with nothing in progress. HTTP/1.1: closed after 10 s between requests. Either: closed when requests in progress have sent nothing for 5 minutes (a client that stops reading) | – |
| Headers | 16 KiB, which must arrive within 10 s | – |
| Standalone (`GET`) event streams | at most 1 hour, and closed within 5 s once a tool call finds the keys revoked | – |
| Failed key checks | after 10 for one access key in 5 minutes, that key is checked at most once every 2 s. After 20 from one client address in 5 minutes, 429 until the window passes | – |

Client addresses are counted per IPv4 address or IPv6 /64. Loopback peers and
trusted proxies are exempt from the per-address connection limit, because
many users share them. A full server answers `503` with `Retry-After`. A busy
user gets `429` with `Retry-After`, or a "server busy" tool error.

## DNS checks on a shared server

The DNS tools send UDP and TCP packets from the server's network, so over
HTTP their targets are restricted:

- Only port 53. Loopback, link-local, cloud metadata, multicast, reserved and
  the server's own addresses are always refused.
- Callers cannot name nameservers (`nameservers`, `nameserver_addresses`)
  unless `VINYLDNS_MCP_HTTP_DNS_CALLER_TARGETS=true`. Even then, they cannot
  reach private ranges.
- Nameservers found in DNS or VinylDNS may be private, because internal
  primaries are normal. Servers set by the operator in
  `VINYLDNS_MCP_DNS_NAMESERVERS` are always allowed.
- `VINYLDNS_MCP_DNS_ALLOWED_NETS` (a list of `cidr[:port]`) allows extra
  ranges and ports, for example `127.0.0.1/32:19001` for a local test server.
  Setting it turns on strict mode: every target the operator did not set must
  match an entry.

A refused target is reported with `refused_by_policy`; see
[TOOLS.md](TOOLS.md#dns-cross-check-read-only-always-available). Nothing is
sent to it.

## Logs

Logs go to stderr. Over HTTP the default filter is `info,rmcp=warn`, and
`rmcp=warn` is added to any `VINYLDNS_MCP_LOG` that does not mention `rmcp`.
At lower levels the MCP library logs raw session IDs (at info) and whole
messages, including plan tokens (at trace); name `rmcp` explicitly to get
them, for debugging only. Audit
lines use the target `vinyldns_mcp::audit`, so a filter such as
`warn,vinyldns_mcp::audit=info` keeps only them. Each tool call logs one line:

```
INFO vinyldns_mcp::audit: event="tool_call" principal=okAccessKey session_hash="3f9a0c1d2e4b" ip=192.0.2.7 tool="list_zones" outcome="ok"
```

- `principal` is the access key. It is logged only after VinylDNS has
  accepted it.
- `session_hash` is a short hash of the session ID, so a log line cannot be
  used to take over a session.
- `ip` is the client address. It is left out when the address is not known,
  and `session_hash` is left out for calls without a session.
- `tool` is `unknown` for names the server does not have.
- `outcome` is `ok`, `error` or `protocol_error`.

Each failed key check logs `event="auth_fail"` with:

- `reason_class`: `missing`, `malformed`, `rejected` and so on;
- `ak_tag`: a keyed hash of the access key, so repeated attempts can be
  matched without logging keys that may be mistyped secrets;
- `ip`.

Secrets and session IDs are never logged.

## Operations

- **Shutdown:** on `SIGTERM` or Ctrl-C, the server stops accepting, ends all
  sessions, and gives requests in progress up to 10 seconds to finish.
- **State:** sessions and plans live in memory. A restart ends every session,
  and clients reconnect. Run one instance per deployment, or pin each user to
  one instance: plans are not shared between processes.
- **Hardening:** the process disables core dumps and, on Linux, ptrace access,
  so secrets cannot be read from a dump. A TLS key file that other users can
  read gets a warning at startup.

## All settings

See [CONFIGURATION.md](CONFIGURATION.md#http-transport).
