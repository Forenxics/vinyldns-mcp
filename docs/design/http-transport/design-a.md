# Task 22 design A: streamable HTTP with caller-supplied VinylDNS keys

Architect A. Design only; nothing in the repo was changed.
Code refs are to `vinyldns-mcp` main at `5938f11`, rmcp 3.16.0 (`~/.cargo/registry/src/*/rmcp-3.16.0`),
VinylDNS 0.20.2 (the VinylDNS source tree).

## 0. The argument in one paragraph

VinylDNS's API has exactly one authentication mode: SigV4-style HMAC with a per-user access/secret key
(`ProductionVinylDNSAuthenticator`, `modules/api/.../route/VinylDNSAuthentication.scala:42-150`, the only
`VinylDNSAuthenticator` implementation; OIDC exists only in the portal). There is no bearer token, no
impersonation header, no "act as user X". So *any* shared server must, at the moment it calls VinylDNS,
hold the caller's own keys, or hold one shared key (which destroys per-user permissions and audit, the
first layer in `docs/SECURITY.md:9-13`). An OAuth front door (design B) authenticates the human to the
MCP server but then still needs a vault mapping each identity to that user's VinylDNS keys, i.e. it
stores everyone's secrets at rest. Design A never stores a secret: each request brings the caller's keys,
the server signs with them for the duration of that request, and forgets them. VinylDNS remains the only
authority; the MCP server adds no privilege of its own. The price: the secret now crosses the network to
the MCP server (today it never leaves the user's machine, `docs/SECURITY.md:84-85`), and the MCP client
config holds the secret just as it does today in env vars.

## 1. Transport

**rmcp features.** Add `transport-streamable-http-server` (rmcp `Cargo.toml:192-196`; pulls
`server-side-http`, `transport-worker`, `tower`). Keep `default-features = false`. Serve with
`hyper` 1 + `hyper-util` (`server-auto`, `service`, `tokio`), already in `Cargo.lock` (hyper 1.13.1,
hyper-util 0.1.22) via reqwest; no axum (it is only an rmcp dev-dep, rmcp `Cargo.toml:1133`).
TLS via `tokio-rustls` 0.26 (already locked) on the existing `rustls` 0.23.49 + `aws-lc-rs` provider.
New direct deps: `hyper`, `hyper-util`, `http`, `http-body-util`, `tokio-rustls`, `rustls-pki-types`
(PEM parsing via its `pem` feature), `zeroize`, `tokio-util` (CancellationToken; already transitive).
All Apache/MIT/ISC. Must be re-checked with `cargo deny` and MSRV 1.89 before committing to versions
(not verified).

**Service shape.** `StreamableHttpService::new(factory, Arc<BoundedSessionManager>, config)`
(rmcp `tower.rs:1635`). The factory takes no arguments (`tower.rs:1516`) and is called once per session
in legacy mode and **once per request** for protocol 2026-07-28, which has no sessions (`tower.rs:228-233`,
SEP-2567), and also for header validation (`tool_schema`, `tower.rs:1812-1817`). So the factory must be
cheap and cannot carry identity: it returns `HttpServer { template: Arc<VinylDnsServer>, state }`, a thin
`ServerHandler` (section 3) that reads the caller from the request.

**Stateful sessions.** `legacy_session_mode: true` (rmcp default, `tower.rs:344`) so pre-2026-07-28
clients get `Mcp-Session-Id` sessions and elicitation over SSE. 2026-07-28 requests are served
statelessly regardless (`tower.rs:228-233`); the design never depends on a session existing.

**Endpoint.** `POST|GET|DELETE /mcp` → rmcp; `GET /healthz` → 200; anything else 404. The router is a
~40-line `tower::Service` in front of rmcp (no framework).

**Bind.** `VINYLDNS_MCP_HTTP_BIND`, default `127.0.0.1:8765`. Startup rules:
- loopback bind: TLS optional (local single user, or a TLS-terminating proxy on the same host / pod);
- non-loopback bind: TLS cert and key **required**; no override. Plain HTTP would carry secret keys.
- `0.0.0.0`/`::` count as non-loopback.

**TLS: in-process rustls (chosen).** Because the request carries a raw secret, I want the server, not an
operator's proxy config, to guarantee it is encrypted on every hop. A terminating reverse proxy sees the
secret in clear and many log request headers on error/debug paths; a proxy that speaks plain HTTP to a
non-loopback backend leaks it on the wire. With in-process TLS the only party seeing the key is this
process. Proxies are still supported in TCP/TLS passthrough mode, or terminating on loopback. TLS ≥1.2
(rustls default), ALPN `h2,http/1.1`. Cert reload requires restart (v0.3.0); mTLS is out of scope.

**Host / Origin (DNS rebinding).** `allowed_hosts` default is loopback (`tower.rs:347`); keep it for
loopback binds. For non-loopback binds `VINYLDNS_MCP_HTTP_ALLOWED_HOSTS` is required (startup error
otherwise); `disable_allowed_hosts()` is never called. Origin: call `enforce_origin_validation()`
(`tower.rs:271-272,378`) with `VINYLDNS_MCP_HTTP_ALLOWED_ORIGINS` (default empty) so **any** request
carrying an `Origin` header is rejected unless listed; native MCP clients send none. rmcp also requires
`Content-Type: application/json` and `Accept` of both JSON and SSE (`tower.rs:2245-2275`), which forces a
CORS preflight we never answer. Custom credential headers (below) are never attached ambiently by
browsers, so there is no CSRF path even if Origin checks were bypassed.

**Limits.**
- Body: `max_request_body_bytes` = `VINYLDNS_MCP_HTTP_MAX_BODY_BYTES`, default 1 MiB (rmcp default 4 MiB,
  `tower.rs:54`; enforced while streaming, 413, `server_side_http.rs:238`). A 1000-change batch is ~200 KB.
- Headers: hyper defaults (http1 max 100 headers); h2 `max_header_list_size` 16 KiB; header read timeout 10 s
  (slowloris).
- Sessions: `BoundedSessionManager` wraps `LocalSessionManager` (trait `session.rs:90`), refusing
  `create_session` past `VINYLDNS_MCP_HTTP_MAX_SESSIONS` (default 100) and, via the session→principal
  registry (section 3), past 10 per principal. Limitation: rmcp maps a `create_session` error to 500
  (`tower.rs:2425-2428`), so the middleware pre-checks counts and returns 503 itself; the manager check is
  the backstop.
- Idle: `SessionConfig.keep_alive` = `VINYLDNS_MCP_HTTP_SESSION_IDLE_SECS`, default 900 (rmcp default 300 s,
  `local.rs:1355-1370`); `init_timeout` 60 s (default); `sse_keep_alive` 15 s (needed for idle detection,
  `tower.rs:221-224`).
- Rate: per-principal token bucket (`VINYLDNS_MCP_HTTP_RATE_LIMIT`, default 20 req/s, burst 40); per-client-IP
  auth-failure bucket (5 failures / minute → 429 for 5 min); global in-flight limit 64
  (`tower::limit::ConcurrencyLimit`). Behind a proxy the IP is the proxy's; `X-Forwarded-For` is ignored
  in v0.3.0 (spoofable), so failure limits are coarse there (residual).

## 2. Identity and credentials

**Wire format.** Two headers on **every** HTTP request (initialize, every POST, GET stream, DELETE):
`X-VinylDNS-Access-Key` and `X-VinylDNS-Secret-Key`. Every request, not once per session, because
2026-07-28 has no sessions and because a session id alone must never be a bearer credential. Mainstream
clients configure static per-server headers (e.g. Claude Code `"headers": {...}` with `${ENV}` expansion;
not verified per client). I prefer custom headers to `Authorization: Basic`: browsers attach Basic
credentials ambiently after a prompt (CSRF), and `Authorization` stays free for MCP's OAuth spec, so
design B can be layered later. We never send `WWW-Authenticate`.

**Gate middleware (`src/http/auth.rs`), per request, before rmcp:**
1. Reject (401, JSON-RPC error body, generic message) if either header is missing, duplicated, non-ASCII,
   or longer than 256 bytes. `/healthz` is exempt.
2. Copy the values into `Zeroizing<String>` and **remove both headers from `Parts`** before forwarding,
   so rmcp, `RequestContext.extensions` (which carries `http::request::Parts`, `tower.rs:1457-1510,2330`)
   and any `{parts:?}` debug log never see the secret. Insert `Caller` into `parts.extensions` instead.
3. `fp = HMAC-SHA256(process_random_key, access ‖ 0x00 ‖ secret)` (`hmac`, `sha2` are deps). Look up `fp`
   in the validation cache (TTL `VINYLDNS_MCP_HTTP_AUTH_CACHE_SECS`, default 60; max 10 000 entries, LRU).
   On miss, make one signed `GET groups?maxItems=1` with those keys, the same probe as `check_connection`
   (`server.rs:704-712`). 2xx → cache; 401/403 → 401 to client and count a failure for the IP; VinylDNS
   unreachable → 503, not cached. Concurrent misses for the same `fp` share one probe (single-flight).
4. Optional `VINYLDNS_MCP_HTTP_ALLOWED_ACCESS_KEYS` (comma list): reject others with 403 before probing.
5. Session binding: if the request carries `Mcp-Session-Id`, it must be registered to the same `fp`;
   otherwise 404 (same as an unknown session, no oracle). On an initialize response carrying a new
   `Mcp-Session-Id`, register `session → fp`. rmcp itself does not tie sessions to credentials (it only
   looks the id up, `tower.rs:2294-2310`), so this check is what stops a stolen session id being used
   with other keys.

`Caller { access_key: String, fp: [u8; 32], secret: Zeroizing<String> }` with a redacting `Debug`;
`principal_id` for logs/state = `access_key` (VinylDNS treats it as an identifier, not a secret;
`VinylDNSAuthentication.scala:164` puts it in error messages). The API has no "whoami" route
(`MembershipRouting.scala` paths at :55-213), so the username is not resolved in v0.3.0.

**Where secrets live.** Only in the request-scoped `Caller` and the per-request `Signer` built from it.
`Signer.secret_key` becomes `Zeroizing<String>` (`signer.rs:48`) and the derived `AWS4{secret}` buffer
(`signer.rs:88`) and intermediate HMAC keys are zeroized. Nothing with a secret is stored in the
validation cache, session registry, pending store or logs. The shared `reqwest::Client` (`client.rs:140`)
is reused; only the signer is per request (`VinylDnsClient::with_signer`).

**Rotation / revocation.** Every VinylDNS call is signed with the keys on *that* request, and VinylDNS
re-authenticates every call and rejects locked accounts (`VinylDNSAuthentication.scala:155-165`). So the
cache only gates entry; it grants no authority. Revoked/regenerated keys fail at VinylDNS immediately;
the gate notices within 60 s. Rotating keys changes `fp`, which orphans that user's sessions and pending
plans (desired: a new key is a new principal). A 401 from VinylDNS mid-session evicts `fp` from the cache.

**Missing / invalid keys.** HTTP 401 before any MCP processing; no session is created, the factory is not
called for initialize. Hint text in `client.rs:113-115` gets an HTTP variant ("check the
X-VinylDNS-* headers in your MCP client config").

**HTTP mode refuses** to start if `VINYLDNS_ACCESS_KEY`/`VINYLDNS_SECRET_KEY` are set: there is no
server credential and therefore no code path that can fall back to one.

## 3. Isolation

**Per-caller client.** `HttpServer` implements `ServerHandler`: `get_info`, `list_tools`, `get_tool`
delegate to the template; `call_tool` reads `Caller` from `ctx.extensions → Parts.extensions`, refuses
with an internal error if absent (defence in depth), and runs the call on
`template.for_caller(client_for(caller), owner)`, a cheap clone (`VinylDnsServer` is `Clone`,
`server.rs:440`; `ToolRouter` clone is a map of `Arc`s; not benchmarked). The template's own `client` is
an `Unauthenticated` variant whose `send` returns an error, so a missed substitution fails closed.
`ctx.peer` is passed through unchanged, so elicitation still goes to the right client.

**Pending plans.** Today one `Arc<PendingStore>` per server, global cap 100 (`server.rs:689`,
`pending.rs:18`). In HTTP mode one store is shared by all instances (needed: stateless requests get a new
instance each time) and each entry gets `owner: Owner { fp, session: Option<SessionId> }`.
`peek/take/discard/list` (`pending.rs:176-220`) take `&Owner` and treat a non-matching owner exactly like
a missing token (same `NotFound` text, same timing path): a token from session X never applies in session
Y, nor for another user, nor for the same user's stateless requests. Caps: 20 per owner, 1000 global
(`VINYLDNS_MCP_HTTP_MAX_PENDING`), so one user cannot exhaust another's plans. `close_session` purges
that session's plans. stdio uses `Owner::Local`, so behaviour there is unchanged.
**Confirm signs with the keys on the confirm request**, not the plan request; plans contain no secret.

**Caches.** `ZoneCache` (`server.rs:638`) and `LookupCache` (`server.rs:1428`) are per call; nothing
else caches VinylDNS data. The validation cache holds only `fp → expiry`.

**Policy file, tool allowlist, writes/admin flags** stay server-wide, set by the operator, identical to
stdio. VinylDNS still enforces per-user rights (zone ACLs, support/super user for batch review). Per-user
policy is out of scope. Admin tools exposed only if `VINYLDNS_MCP_ENABLE_ADMIN=true`; for a team server I
recommend a separate instance for admins, optionally gated with `VINYLDNS_MCP_HTTP_ALLOWED_ACCESS_KEYS`.

## 4. Confirmation over HTTP

Semantics of `VINYLDNS_MCP_CONFIRMATION` are unchanged (`server.rs:1361-1399`):
- Pre-2026-07-28 clients (legacy sessions): elicitation works; the request goes over the POST's SSE
  stream to that session's peer. `elicit` and `auto` behave as on stdio.
- 2026-07-28 clients (stateless): `forbids_server_requests` (`server.rs:588-592`) is true, so `elicit`
  refuses every change and `auto` falls back to the client's tool approval prompt (task 53 unchanged).
- New for HTTP only: when the mode is `elicit`, `HttpServer::supported_protocol_versions` drops
  2026-07-28 (hook at rmcp `handler/server.rs:500`), so dual-version clients negotiate 2025-11-25 and keep
  elicitation, and new-only clients fail at connect instead of at confirm. **Needs verification** that
  rmcp's stateless 2026-07-28 path honours the list.
- The operator, not the user, chooses the mode on a shared server. Docs recommend `elicit` for team
  servers, plus "never auto-approve `confirm_change`".

## 5. Configuration

| Variable | Default | Notes |
|---|---|---|
| `VINYLDNS_MCP_TRANSPORT` | `stdio` | `stdio` or `http`. |
| `VINYLDNS_MCP_HTTP_BIND` | `127.0.0.1:8765` | Non-loopback requires TLS. |
| `VINYLDNS_MCP_HTTP_TLS_CERT` / `_TLS_KEY` | – | PEM paths; both or neither. Key file mode checked (warn if group/world readable). |
| `VINYLDNS_MCP_HTTP_ALLOWED_HOSTS` | loopback | Required for non-loopback binds. |
| `VINYLDNS_MCP_HTTP_ALLOWED_ORIGINS` | empty (any Origin rejected) | |
| `VINYLDNS_MCP_HTTP_ALLOWED_ACCESS_KEYS` | – (any valid key) | Set but empty = error (existing convention, `config.rs:113-123`). |
| `VINYLDNS_MCP_HTTP_MAX_BODY_BYTES` | `1048576` | |
| `VINYLDNS_MCP_HTTP_MAX_SESSIONS` | `100` | 10 per principal. |
| `VINYLDNS_MCP_HTTP_SESSION_IDLE_SECS` | `900` | |
| `VINYLDNS_MCP_HTTP_RATE_LIMIT` | `20` | Requests/s per principal; burst 2×. |
| `VINYLDNS_MCP_HTTP_AUTH_CACHE_SECS` | `60` | `0` = probe every request. |
| `VINYLDNS_MCP_HTTP_MAX_PENDING` | `1000` | 20 per owner. |

Stdio-only: `VINYLDNS_ACCESS_KEY`, `VINYLDNS_SECRET_KEY` (forbidden in http mode). `VINYLDNS_MCP_HTTP_*`
set in stdio mode → startup error (catches a mistyped transport). Everything else applies to both.
`Config` gains `transport: Transport` and `http: Option<HttpConfig>`; `access_key/secret_key` become
`Option` (stdio requires them). `--help` (`main.rs:7-32`) lists the new variables.

## 6. Operations

- **Audit log** (stderr, `tracing`, target `vinyldns_mcp::audit`): one line per tool call with
  `access_key`, `session` (id or `stateless`), `peer_ip`, `tool`, outcome; for `confirm_change` also
  `kind`, zone, VinylDNS change/batch id and the token's first 8 chars. Auth failures log `peer_ip` and
  the access key only if it is ≤ 64 printable chars. Never headers, never the secret, never the full token.
  VinylDNS's own audit stays per user because requests are signed with user keys.
- **Log hygiene:** default filter in http mode is `info,rmcp=warn`; rmcp logs messages at `trace`
  (`tower.rs:1688`), and tool args may contain TSIG keys, so docs warn against `trace` in production.
  Our `Signer`/`Caller`/`Config` `Debug` impls redact. Outgoing VinylDNS signatures are never logged:
  VinylDNS does not check request freshness (`Aws4Authenticator.scala:98-133` compares signatures only),
  so a logged signed request is replayable indefinitely.
- **Health:** `GET /healthz` (no auth, no VinylDNS call) → `200 ok`; `GET /healthz?ready` additionally
  calls the unauthenticated `GET /status` (`StatusRouting.scala:68`).
- **Shutdown:** SIGTERM/SIGINT cancels `config.cancellation_token` (terminates sessions, `tower.rs:241-244`),
  stops accepting, drains in-flight requests up to 10 s. Pending plans are in memory and are lost
  (documented; clients re-plan).
- **Metrics:** out of scope for v0.3.0 (counters are cheap to add later; a `/metrics` endpoint is more
  attack surface).

## 7. Testing

Unit: header parsing/limits; `fp` stability and sensitivity; cache TTL, single-flight, eviction on 401;
`Owner` matching in `PendingStore` (cross-owner `peek/take/discard/list` all `NotFound`, per-owner cap);
config validation (non-loopback without TLS, missing allowed hosts, stdio keys in http mode, HTTP vars in
stdio mode); `Debug` redaction of `Caller`/`Signer`.

E2E in-process (`tests/http.rs`): dev-dep rmcp features `transport-streamable-http-client-reqwest`;
start the server on `127.0.0.1:0` against wiremock VinylDNS (existing pattern). Cases:
- happy path: initialize, `list_zones`, plan, confirm; wiremock asserts the VinylDNS `Authorization`
  credential is the *caller's* access key for each of two users;
- **cross-session token reuse:** user A plans in session 1; confirm from session 2 (same keys), from user B,
  and from a stateless 2026-07-28 request all return `NotFound`; wiremock sees no write;
- **session hijack:** user B's keys with user A's `Mcp-Session-Id` → 404;
- **bad Origin** → 403; bad `Host` → 403; **missing/invalid keys** → 401 with no VinylDNS write and the
  failure limiter tripping after 5;
- **oversized body** → 413; session cap → 503; rate limit → 429;
- elicitation over legacy session (accept, decline) and `elicit` + 2026-07-28 refusal;
- log capture: secret never appears in captured logs at `trace`.

Live: `scripts/smoke_test_http.py` starts `vinyldns-mcp` with `VINYLDNS_MCP_TRANSPORT=http` on loopback
against the quickstart, speaks streamable HTTP with `urllib` (no new Python deps), uses the quickstart's
two users (`ok` and `dummy`; check `scripts/quickstart_up.sh`) to prove per-user permissions (dummy is
refused on ok's zone by VinylDNS) and cross-user token rejection. Add a step to `smoke.yml` after the
policy suite (`smoke.yml:56`). A TLS variant uses a throwaway self-signed cert generated in the test.

## 8. Docs and versioning

v0.3.0 minor: additive, stdio default and unchanged. Changes: new `docs/HTTP.md` (deployment, client
config examples, proxy guidance), `CONFIGURATION.md` (table + "HTTP mode" profile), `SECURITY.md` (new
layer: per-request caller keys; amend "secret never sent over the network" to "never sent over the network
in stdio mode; in http mode sent only to this server over TLS"; new threats), `README.md`, `TOOLS.md`
(`check_connection` wording), `DEVELOPMENT.md` (new tests), `TASKS.md`/`PROJECT_STATUS.md`, CHANGELOG
`### Added`: "Streamable HTTP transport (`VINYLDNS_MCP_TRANSPORT=http`): one server for a team; each
client sends its own VinylDNS keys, so permissions and audit stay per user. TLS built in; Host/Origin
checks, body, session and rate limits."
Out of scope for v0.3.0: OAuth / MCP authorization spec (design B, can layer on `Authorization`),
per-user policy, mTLS, cert hot reload, multi-instance session store (`session_store`, `tower.rs:298`),
`/metrics`, `X-Forwarded-For` trust, task 53.

## 9. Threats

Defended:
1. Network eavesdropping on keys: TLS required off loopback; no plaintext override.
2. Acting with someone else's authority: no server credential exists; every VinylDNS call is signed with
   the keys on the same request; template client fails closed.
3. Cross-user / cross-session token use: `Owner` binding in the store; indistinguishable `NotFound`.
4. Session hijack via leaked `Mcp-Session-Id`: session bound to `fp`; keys required on every request.
5. DNS rebinding / browser CSRF: Host allowlist, Origin enforced, JSON content type + custom headers
   (preflight, no ambient creds), no `WWW-Authenticate`.
6. Secret leakage via logs/debug/rmcp extensions: headers stripped before rmcp; redacting `Debug`;
   zeroized buffers; no secret in any long-lived structure.
7. Resource exhaustion: body, header, session, per-user pending, rate and concurrency limits; idle timeout.
8. Key oracle / brute force: per-IP failure limiter; probes deduplicated; optional access-key allowlist.
9. Stale authorization after revocation: authority is VinylDNS's per-call check, not the cache.

Residual (accepted):
- The MCP server process sees every user's secret in memory while handling their requests; a compromised
  server host = compromised keys of active users. (Design B's vault has this too, at rest.)
- The secret is stored in each MCP client's config, as today.
- A compromised MCP client can do anything its user can (unchanged, `SECURITY.md:70-74`).
- Zeroization is best-effort: hyper/h2 header buffers and allocator copies are not zeroized.
- VinylDNS signatures have no freshness check; out of our control.
- Per-IP limits are coarse behind a proxy; operators should rate-limit at the edge too.
- Pending plans are lost on restart; single instance only (no horizontal scaling in v0.3.0).
- 2026-07-28 clients cannot get server-side elicitation (task 53).
- A TLS-terminating proxy, if the operator chooses one on loopback, sees secrets.

## 10. Implementation plan

1. Signer/Client: `Zeroizing` secret, `VinylDnsClient::with_signer`, `Unauthenticated` variant (~80 LOC;
   `signer.rs`, `client.rs`, `Cargo.toml`).
2. `PendingStore` owners and caps, stdio `Owner::Local` (~120 LOC + tests; `pending.rs`, `server.rs`).
3. Config: `Transport`, `HttpConfig`, validation rules (~200 LOC + tests; `config.rs`).
4. `VinylDnsServer::for_caller` + `HttpServer` handler wrapper (~150 LOC; `server.rs`, new `src/http/handler.rs`).
5. Gate middleware, validation cache, session registry, rate limiter, `BoundedSessionManager`
   (~450 LOC + tests; new `src/http/{auth,limits,sessions}.rs`).
6. Listener: hyper-util accept loop, TLS, router, health, shutdown (~200 LOC; new `src/http/mod.rs`, `main.rs`).
7. E2E tests (~500 LOC; `tests/http.rs`).
8. Live smoke script + `smoke.yml` step (~250 LOC).
9. Docs, CHANGELOG, tracking; twin review per `CLAUDE.md`.

Total ≈ 1.4k LOC code + ≈ 1k LOC tests; 2 PRs (1-3 refactor with no behaviour change; 4-9 the feature).

## Not verified

- Exact rmcp 3.16 behaviour of `supported_protocol_versions` on the stateless 2026-07-28 path (section 4).
- Which MCP clients send custom headers on every streamable-HTTP request (GET stream and DELETE included).
- Dependency versions vs MSRV 1.89 and `cargo deny` for the new direct deps.
- Cost of cloning `VinylDnsServer`/`ToolRouter` per call (expected small).
- Quickstart user names for the two-user smoke test.
