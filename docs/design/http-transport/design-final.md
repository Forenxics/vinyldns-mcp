# Task 22 final design: streamable HTTP transport with caller-supplied VinylDNS keys (v0.4.0)

Status: accepted by the red team (`final-ruling.md`), with its 5 MUSTs and listed SHOULDs folded in, and approved by
the owner on 2026-12-22 (see "Owner decisions"). Not built yet.

> **Version note.** The review was run while task 22 was planned for v0.3.0, so the review files say "v0.3.0" for
> this design and "v0.4.0" for OAuth. The owner then released tasks 26-33 as v0.3.0 and moved task 22 to v0.4.0.
> This file uses the new numbers: keys mode is v0.4.0, and OAuth (design B) comes in a later release.
Code refs: `vinyldns-mcp` main @ `ffc78b6`, rmcp 3.16.0, reqwest 0.13.5, VinylDNS 0.20.2.

## Summary

v0.4.0 adds an opt-in streamable HTTP transport (`VINYLDNS_MCP_TRANSPORT=http`), so one server can serve a team.
stdio stays the default and is unchanged.

- **Credentials.** Every HTTP request carries the caller's own VinylDNS access key and secret key, in
  `X-VinylDNS-Access-Key` / `X-VinylDNS-Secret-Key`, over TLS. The server signs that request's VinylDNS calls with
  those keys and keeps no secret beyond the request. VinylDNS permissions and audit therefore stay per user, the
  server holds no credential of its own, and nothing secret is stored at rest.
- **Ownership.** Every piece of per-user state is owned by a `PrincipalId`: plans, sessions, rate limits and the
  future task-53 state.
- **DNS check tools.** Over HTTP they apply a type-enforced outbound address policy: port 53, metadata, loopback
  and local addresses denied, caller-supplied targets off by default.
- **Room for OAuth.** The design leaves an explicit seam (`CredentialResolver`, `PrincipalId`, `ToolCeiling`,
  `VINYLDNS_MCP_HTTP_AUTH`), so Architect B's OAuth mode can arrive in a later minor release.
- **The cost, stated plainly.** In HTTP mode the secret key crosses the network (TLS only) on every request and
  lives in each MCP client's config.

## Decisions

| Decision | Choice | Why | Rejected alternative |
|---|---|---|---|
| Who authenticates to VinylDNS | The caller's own keys, sent with every request | VinylDNS has only HMAC key auth: one authenticator (`VinylDNSAuthentication.scala:42-150`), no impersonation, no whoami | OAuth front door + server key vault (design B): every enrolled user's keys at rest, an IdP dependency, ~3× the code. Deferred to a later release. A shared service account was rejected outright: it breaks per-user ACLs and audit. |
| Credential transport | Two custom headers on **every** HTTP request | 2026-07-28 has no sessions, so a session ID must never act as the credential. Browsers never attach custom headers on their own. `Authorization` stays free for OAuth. | `Authorization: Basic` (browsers cache and attach it ambiently); once per session (that makes the session ID a bearer token). |
| Key validation | One signed `GET groups?maxItems=1` per new key pair, cached 60 s | It is the call `check_connection` already makes (`server.rs:706-716`). VinylDNS re-checks every real call anyway. | A probe on every request (load on VinylDNS); no probe (bad keys only fail at the first tool call). |
| TLS | In-process rustls, required for any non-loopback bind | The secret is in the request, so the process guarantees encryption on every hop | Proxy-only TLS: the proxy sees the secret, and its config is outside our control. Owner decision 2: in-process, required. |
| HTTP stack | rmcp `StreamableHttpService` behind a small tower gate on hyper-util | No framework dependency. The gate needs raw `Parts`. | axum (an extra dependency for 3 routes). |
| Sessions | rmcp legacy sessions on; never relied on | Older clients get elicitation. 2026-07-28 is stateless anyway (`tower.rs:228-233`). | Stateless only (loses elicitation). |
| Plan ownership | `Owner { principal: PrincipalId, session: Option<SessionId> }`, whole-value equality | Stops cross-user and cross-session confirms, and extends to OAuth unchanged | A token-only lookup (today, `pending.rs:176-200`); `fp`-only ownership (needs a second migration for OAuth). |
| Confirm keys | The confirm request's keys sign the write. The owner match guarantees they are the creator's. | No secret is ever stored in a plan | Storing the creator's keys with the plan. |
| DNS outbound | Type-enforced `AddressPolicy`. Port 53; always-deny set; private ranges allowed for discovered NS and glue; caller targets off and never private by default; strict mode via `ALLOWED_NETS` | Blocks SSRF and port scanning without breaking the tools' main use, which is internal primaries on private addresses | Deny RFC 1918 by default (breaks the normal deployment); no policy (SSRF). |
| `token` confirmation over HTTP | Startup error unless `…_ALLOW_TOKEN_CONFIRMATION=unsafe` | On a shared server, a prompt-injected agent could otherwise write with no human in the loop | Allow it silently. |
| `elicit` over HTTP | Don't advertise 2026-07-28 | Clients that speak both versions keep elicitation, and new-only clients fail at connect rather than at confirm. The red team verified this (rmcp `handler/server.rs:126-136`). | Refuse at confirm time (worse UX). |
| Process hardening | `RLIMIT_CORE=0` and `PR_SET_DUMPABLE=0` via `rustix` | Keeps secrets out of core dumps; safe wrappers, so the crate stays free of `unsafe` | `libc` with `unsafe` blocks (B's suggestion). |
| Multi-instance | Out of scope | Plans and sessions are in memory | rmcp `session_store`. |

## 1. Transport

1. **Crates.**
   - rmcp feature `transport-streamable-http-server` (rmcp `Cargo.toml:192-196`), still with
     `default-features = false`.
   - New direct dependencies: `hyper` 1, `hyper-util` (`server-auto`, `service`, `tokio`), `http`,
     `http-body-util`, `tokio-rustls` 0.26, `rustls-pki-types` (PEM), `zeroize`, `tokio-util`, `rustix`
     (`process`, unix), plus an interface-enumeration crate for §4 (choice open, see "Not verified").
   - MSRV 1.89 and `cargo deny` are to be checked when the lockfile is updated.
2. **Service.**
   - `StreamableHttpService::new(factory, Arc<BoundedSessionManager>, cfg)` (`tower.rs:1635`).
   - The factory takes no arguments (`tower.rs:1516`). It runs per session, and per request on 2026-07-28. So it
     returns a cheap `HttpServer { template: Arc<VinylDnsServer>, state: Arc<HttpState> }`.
   - Identity comes from the request (§3).
   - `session_store` stays `None`.
3. **Routes** (an extensible router, room for B's `/.well-known/*` and `/enrolment` later):
   - `POST|GET|DELETE /mcp` goes to the gate, then rmcp.
   - `GET /healthz` is liveness. `GET /healthz?ready` also calls VinylDNS's unauthenticated `GET /status`
     (`StatusRouting.scala:68`), with the result cached for 5 s.
   - Both health routes need no credentials but **do** pass the gate's Host/Origin checks.
   - `/.well-known/*` and everything else → 404, never an MCP response.
4. **Bind and TLS.**
   - `VINYLDNS_MCP_HTTP_BIND` defaults to `127.0.0.1:8765`.
   - A non-loopback bind (including `0.0.0.0` and `::`) requires `VINYLDNS_MCP_HTTP_TLS_CERT` and `_TLS_KEY`
     (rustls, TLS ≥ 1.2, ALPN h2/http1.1). There is no override.
   - On loopback, TLS is optional: local use, or a terminating proxy on the same host or pod.
   - Off-host proxies must use TLS passthrough. Cert reload means a restart.
5. **VinylDNS API transport.**
   - In HTTP mode, a non-loopback `http://` `VINYLDNS_API_URL` is a startup error (today only a warning,
     `config.rs:238-244`, `main.rs:61-63`).
   - The client gets `redirect::Policy::none()` (`client.rs:61-65`), and a 3xx response is an `ApiError`.
     reqwest already strips `Authorization` on cross-host, cross-port or cross-scheme redirects
     (`reqwest-0.13.5/src/redirect.rs:239-251`), so this is defence in depth.
6. **Host / Origin**, enforced in the gate for every route and again by rmcp for `/mcp`:
   - Loopback binds use the loopback host list (rmcp default, `tower.rs:347`).
   - Non-loopback binds require `VINYLDNS_MCP_HTTP_ALLOWED_HOSTS`. `disable_allowed_hosts()` is never called.
   - `enforce_origin_validation()` (`tower.rs:378`): any `Origin` not in `VINYLDNS_MCP_HTTP_ALLOWED_ORIGINS`
     (default empty) → 403.
   - rmcp requires a JSON `Content-Type` (`tower.rs:2255-2275`), which forces a CORS preflight.
   - No `WWW-Authenticate` header is ever sent.
7. **Limits.**
   - Body ≤ 1 MiB (`_MAX_BODY_BYTES`, enforced by rmcp while streaming, 413).
   - Header read timeout 10 s, h2 `max_header_list_size` 16 KiB, connection idle timeout 60 s.
   - Sessions: at most 100 in total and 10 per principal. `BoundedSessionManager` wraps `LocalSessionManager`
     (`session.rs:90`), and the gate pre-checks and answers 503, because rmcp maps a `create_session` error to 500
     (`tower.rs:2425-2428`).
   - Session idle timeout 900 s, init timeout 60 s, SSE keep-alive 15 s.
   - Rate: 20 req/s per principal (burst 40). In flight: 8 per principal, 64 in total.
   - DNS-check tools: 8 in total / 2 per principal. `wait_for_change` (up to 300 s, `wait.rs:27`): 32 / 4.
     Waiting for a permit times out after 5 s with a "server busy" tool error.
   - Every per-principal bucket and semaphore is keyed by `PrincipalId`.

## 2. Identity and credentials

### 2.1 Seam for later auth modes
```rust
enum PrincipalId { Local, Keys([u8; 32]) /* later: OAuth { subject, key_id } */ }
struct Caller { principal: PrincipalId, label: String, signer: Signer, ceiling: ToolCeiling }
trait CredentialResolver { async fn resolve(&self, parts: &mut Parts) -> Result<Caller, AuthReject>; }
```
- `VINYLDNS_MCP_HTTP_AUTH=keys` is the only value in v0.4.0; anything else is a startup error. `KeysResolver` is
  the only implementation.
- `ToolCeiling` is always "all" in keys mode. `HttpServer::list_tools` filters by it, and `call_tool` re-checks it.
- `label` is the access key, set only after VinylDNS has accepted it. It is the audit `principal` field.

### 2.2 KeysResolver: the gate, in order, before rmcp
1. **Host/Origin checks** (§1.6), on every route. Health routes stop here.
2. **Mixed schemes:** `Authorization: Bearer …` together with any `X-VinylDNS-*` header → **400**. This keeps
   clients from relying on the mix before OAuth arrives. A Bearer header alone gets the generic 401.
3. **Header format.**
   - Both headers must be present exactly once.
   - Access key: `^[A-Za-z0-9]{8,128}$`. The quickstart's `okAccessKey` has 11 characters
     (`scripts/smoke_test.py:18`); VinylDNS generates 20 (`User.scala:76`).
   - Secret: `^[\x21-\x7E]{8,128}$`. It is never emitted.
   - Any failure → one generic **401** `{"error":"invalid VinylDNS credentials"}`. The body is identical for
     missing, malformed, unknown key and wrong secret, and VinylDNS's distinct messages
     (`VinylDNSAuthentication.scala:114,146,164`) are never relayed.
4. Optional `VINYLDNS_MCP_HTTP_ALLOWED_ACCESS_KEYS` (keys mode only): other keys get the same 401, with no probe.
5. **Strip both headers from `Parts`.** rmcp copies `Parts` into handler context (`tower.rs:1457-1510`). The
   values move into `Zeroizing<String>`, and the `Caller` goes into `parts.extensions`.
6. **Hashes.** `fp = HMAC-SHA256(k_proc, access ‖ 0x00 ‖ secret)` and `ak_tag = HMAC(k_proc, access)[..8]`, where
   `k_proc` is random per process. Then `principal = PrincipalId::Keys(fp)`.
7. **Validation.** The cache maps `fp → valid_until` (TTL `_AUTH_CACHE_SECS`, default 60; LRU of 10 000).
   - On a miss, go through the limiter (§2.4), then probe. Probes are single-flight per `fp`.
   - 2xx: cache, and add to the known-good set.
   - 401/403: generic 401, count a failure, and **remove the `fp` from the cache and the known-good set**.
   - Network error or 5xx: 503, nothing cached.
   - A 401 or 403 from VinylDNS on **any** later call made with that `fp` also evicts it from both.
8. **Session binding** (§2.3).

### 2.3 Session ↔ principal
- The registry maps `SessionId → PrincipalId`.
- It is written when the initialize response that carries a new `Mcp-Session-Id` passes through the gate, before
  the response is returned.
- A request whose `Mcp-Session-Id` is not registered to the same `PrincipalId` → 404, the same as an unknown
  session. This applies to POST, GET (including `Last-Event-ID` resume) and DELETE.
- `close_session`, which also runs on idle expiry, removes the binding and purges the session's plans.
- A client that omits the headers on GET or DELETE gets a 401. There is never a fallback.

### 2.4 Failure limiter
- **Known-good set:** `fp → last_valid`, kept 24 h, LRU of 10 000, holding HMACs only.
  - A request whose `fp` is cached or known-good is never subject to the failure limits.
  - A VinylDNS 401/403 removes the `fp` (§2.2 step 7), so a revoked pair loses this bypass at once.
- **Per `ak_tag`, unknown `fp`s only:** over 10 failures in 5 min, probes for that access key are **slowed** to one
  per 2 s (others get 429 with `Retry-After`). They are not blocked. An attacker who knows a user's access key
  (access keys are not secret) can delay that user's first probe by ≤ 2 s, not lock them out.
- **Per client IP:** 20 failures in 5 min. Only applies when the IP is real:
  - the TCP peer;
  - or, when the peer is in `VINYLDNS_MCP_HTTP_TRUSTED_PROXIES`, the right-most `X-Forwarded-For` entry that is not
    a trusted proxy.
  - A malformed or non-IP entry means "no real IP" (no per-IP bucket). With a proxy but no trusted list, there are
    no per-IP buckets at all, so no team-wide lockout.
- **Global:** at most 4 concurrent probes and 10/s, with 2 permits reserved for known-good re-probes. Over the
  limit → 503 with `Retry-After`.

### 2.5 Secrets, rotation, streams
- **Where the secret lives:** only in the request's `Caller` and its `Signer`.
  - `Signer.secret_key` becomes `Zeroizing<String>` (`signer.rs:48`). The `AWS4{secret}` buffer (`signer.rs:88`)
    and intermediate keys are zeroized.
  - The cache, known-good set, registry, plans and logs hold no secret.
  - The shared `reqwest::Client` is reused through `VinylDnsClient::with_signer`.
- **Rotation and revocation:**
  - VinylDNS re-authenticates every call and rejects locked accounts (`VinylDNSAuthentication.scala:155-165`).
  - A new key pair means a new principal, so the old sessions and plans are orphaned (intended).
- **Standalone SSE GET streams** end when their `fp` is evicted, or after 1 h.
- HTTP mode refuses to start if `VINYLDNS_ACCESS_KEY` or `VINYLDNS_SECRET_KEY` is set. There is no server
  credential to fall back to.

## 3. Isolation

- **Per-caller client.** `HttpServer: ServerHandler`.
  - `get_info` and `list_tools` (filtered by ceiling) delegate to the template.
  - `call_tool` reads the `Caller` from `ctx.extensions → Parts.extensions`, checks the ceiling, and runs on
    `template.for_caller(client, owner)`. This is a clone; `VinylDnsServer` is `Clone`, `server.rs:440-451`.
  - A missing `Caller` is an internal error (fail closed).
  - The template's client is `Unauthenticated`, and its `send` always errors.
  - `ctx.peer` passes through, so elicitation reaches the right client.
- **Plans.** One shared `PendingStore` in HTTP mode.
  - Today there is one per server (`server.rs:689`) with a global cap of 100 (`pending.rs:18`).
  - `insert`, `peek`, `take`, `discard` and `list` take `&Owner`.
  - A session plan is confirmable only in that session. A stateless (2026-07-28) plan is confirmable only by
    stateless requests of the same principal.
  - A non-owner gets the identical `NotFound`, and the plan stays pending.
  - Caps: 20 per owner, 1000 in total.
  - stdio uses `Owner { principal: Local, session: None }`, so its behaviour is unchanged.
- **Caches.** `ZoneCache` (`server.rs:638`), `LookupCache` (`server.rs:1428`), `DelegationCtx` and the resolver
  are all per call.
- **Server-wide settings.** Policy file, tool allowlist and writes/admin flags are set by the operator. A request
  can never widen tools, policy, API URL or signing scope. Per-user control remains VinylDNS's ACLs. Docs
  recommend a separate instance for admins.

## 4. Outbound DNS address policy (HTTP mode)

**Choke point.** Every DNS packet goes through `dns::query` / `dns::query_message` (`dns.rs:240,283`). The call
sites are `dns_check.rs:193`, `delegation.rs:190,192,254,470` and `fwdrev.rs:257`.
- Both functions will take a `Target` that only `AddressPolicy::admit(addr, Origin)` can build, so a missed check
  is a compile error.
- Targets are resolved once and then queried at exactly that address (`dns_check.rs:143-147`).
- stdio uses `AddressPolicy::Unrestricted` (unchanged behaviour).

| | Caller `nameservers` / `nameserver_addresses` | Discovered NS, glue, PTR follow-up (`fwdrev.rs:242-257`) | Operator `VINYLDNS_MCP_DNS_NAMESERVERS` |
|---|---|---|---|
| Enabled | Off; `VINYLDNS_MCP_HTTP_DNS_CALLER_TARGETS=true` turns it on | Yes | Yes, trusted, not checked |
| Cap | ≤ 10 entries, ≤ 10 resolved addresses | Existing caps (200 delegations, 60 s budget) | — |
| Port | 53, or the port of an explicit `cidr:port` entry | 53 by construction (`dns.rs:589`, `delegation.rs:226`) | Any |
| Always deny | Yes | Yes | — |
| Private (RFC 1918, ULA `fc00::/7`, CGNAT) | **Never by default.** Only if in `_ALLOWED_NETS` | Allowed by default; in strict mode only if in `_ALLOWED_NETS` | — |

- **Always-deny set**, checked after IPv4-mapped and NAT64 (`64:ff9b::/96`) normalisation:
  - `127/8`, `::1`;
  - `0/8`, `::`;
  - `169.254/16`, `fe80::/10`;
  - `fd00:ec2::254`, `100.100.100.200`;
  - `224/4`, `ff00::/8`;
  - `255.255.255.255`;
  - **every local interface address**, enumerated at startup, and the bind address.
- **`VINYLDNS_MCP_DNS_ALLOWED_NETS`** is a list of `cidr` or `cidr:port` entries.
  - A **portless entry means port 53 only**.
  - Entries can explicitly re-allow denied ranges, e.g. `127.0.0.1/32:19001` for the quickstart.
  - Setting the variable turns on **strict mode**: all non-operator targets must fall in it.
- A refused target returns a uniform `{"status":"refused_by_policy"}`, and no packet is sent.

## 5. Confirmation over HTTP

- **Before 2026-07-28 (sessions):** elicitation works over the POST's SSE stream. `elicit` and `auto` behave as on
  stdio.
- **2026-07-28 (stateless):** `forbids_server_requests` (`server.rs:590`) applies. `elicit` refuses; `auto` falls
  back to the client's tool approval.
- **`elicit` in HTTP mode:** 2026-07-28 is not advertised.
- **`token` + writes:** startup error unless `VINYLDNS_MCP_HTTP_ALLOW_TOKEN_CONFIRMATION=unsafe`.
- **`auto` + writes:** a startup warning that for 2026-07-28 clients the client's approval prompt is the only human
  gate.
- **Docs** recommend `elicit` for team servers.
- **Task 53 (later):** the HMAC'd `requestState` contains `Owner` (including the `PrincipalId`), the token and
  `exp`.

## 6. Configuration

| Variable | Default | Notes |
|---|---|---|
| `VINYLDNS_MCP_TRANSPORT` | `stdio` | `stdio` \| `http` |
| `VINYLDNS_MCP_HTTP_AUTH` | `keys` | The only value in v0.4.0; `oauth` is reserved for the OAuth mode |
| `VINYLDNS_MCP_HTTP_BIND` | `127.0.0.1:8765` | Non-loopback requires TLS |
| `VINYLDNS_MCP_HTTP_TLS_CERT` / `_TLS_KEY` | – | PEM; both or neither; warn if the key is group/world readable |
| `VINYLDNS_MCP_HTTP_ALLOWED_HOSTS` | loopback | Required off loopback |
| `VINYLDNS_MCP_HTTP_ALLOWED_ORIGINS` | empty (any `Origin` → 403) | |
| `VINYLDNS_MCP_HTTP_ALLOWED_ACCESS_KEYS` | – | Keys mode only; set but empty is an error (`config.rs:113-123`) |
| `VINYLDNS_MCP_HTTP_TRUSTED_PROXIES` | – | CIDRs whose `X-Forwarded-For` is honoured |
| `VINYLDNS_MCP_HTTP_MAX_BODY_BYTES` | `1048576` | Maximum 1 MiB |
| `VINYLDNS_MCP_HTTP_MAX_SESSIONS` | `100` | 10 per principal |
| `VINYLDNS_MCP_HTTP_SESSION_IDLE_SECS` | `900` | |
| `VINYLDNS_MCP_HTTP_RATE_LIMIT` | `20` | req/s per principal, burst ×2 |
| `VINYLDNS_MCP_HTTP_AUTH_CACHE_SECS` | `60` | `0` = probe on every request |
| `VINYLDNS_MCP_HTTP_MAX_PENDING` | `1000` | 20 per owner |
| `VINYLDNS_MCP_HTTP_DNS_CALLER_TARGETS` | `false` | |
| `VINYLDNS_MCP_DNS_ALLOWED_NETS` | – | `cidr[:port]`; a portless entry means 53; turns on strict mode. Accepted in stdio but only enforced over HTTP. |
| `VINYLDNS_MCP_HTTP_ALLOW_TOKEN_CONFIRMATION` | – | Must be the literal `unsafe` |

- `VINYLDNS_ACCESS_KEY` and `VINYLDNS_SECRET_KEY` are stdio-only and forbidden in HTTP mode.
- Any `VINYLDNS_MCP_HTTP_*` variable set in stdio mode is a startup error.
- `VINYLDNS_MCP_OAUTH_*` and `VINYLDNS_MCP_KEYSTORE_*` are reserved for the OAuth mode.
- `Config` gains `transport` and `http: Option<HttpConfig>`. The keys become `Option`. `--help` lists the new
  variables.

## 7. Operations

- **Audit** (`target = "vinyldns_mcp::audit"`, JSON lines, structured fields only):
  - `auth_fail{reason_class, ak_tag, ip}`;
  - `tool_call{principal, session_hash, ip, tool, outcome}`;
  - `plan_created/confirmed/applied/declined{principal, session_hash, token_hash, kind, zone, change_id}`;
  - `dns_refused{principal, origin, addr}`.

  `principal` is `principal_label()` (the access key), and it appears only after VinylDNS has accepted the key.
  Hashes are SHA-256 prefixes. Never logged: header values, secrets, signatures, raw session IDs, tokens or
  previews.
- **Log hygiene:**
  - The default filter in HTTP mode is `info,rmcp=warn`. rmcp logs whole messages at `trace` (`tower.rs:1700`),
    and those can contain TSIG keys, so the docs warn against `trace` in production.
  - Outgoing signed headers are never logged: VinylDNS has no freshness check (`Aws4Authenticator.scala:98-133`),
    so a logged signature could be replayed.
- **Hardening:** `RLIMIT_CORE=0`, plus `PR_SET_DUMPABLE=0` on Linux. A failure is logged as a warning.
- **Shutdown:** SIGTERM/SIGINT cancels `cancellation_token` (`tower.rs:241-244`) and drains for up to 10 s. Plans
  are lost (documented).
- **Metrics:** none.

## 8. Testing

**Unit:**
- Header regexes at **7, 8, 128 and 129** characters for both headers.
- The generic 401 body is byte-identical across all failure reasons.
- Bearer + keys → 400.
- `fp` and `ak_tag`.
- Cache and known-good set: revoke a key, then the limiter applies again.
- `ak_tag` slow-down, not lockout.
- `X-Forwarded-For` parsing, including malformed entries → no IP.
- `Owner` and `PrincipalId` equality and caps.
- `AddressPolicy`:
  - every deny range, including mapped/NAT64 forms and local interfaces;
  - a portless `ALLOWED_NETS` entry is port 53 only;
  - caller `10.0.0.1:53` without `ALLOWED_NETS` → refused;
  - strict mode, re-allow, caps.
- Config startup rules.
- Redaction.

**E2E in process** (`tests/http.rs`; rmcp dev feature `transport-streamable-http-client-reqwest`; wiremock
VinylDNS; a local UDP/TCP DNS stub):
- T-1 Host/Origin, on `/mcp` and on `/healthz`.
- T-2 401 on initialize, POST, GET and DELETE, with the session count unchanged.
- T-3 another user's session ID → 404.
- T-4 cross-user and cross-session list/confirm/discard → `NotFound`, and the plan survives.
- T-5 the write is signed with the creator's access key.
- T-6 cross-principal `Last-Event-ID` resume → 404.
- T-7 refused caller targets and a planted-glue case: the stub receives **zero packets**.
- T-8 413, session cap → 503, slow headers, busy semaphores.
- T-9 a `trace` log capture has no secrets, signatures, raw session IDs or tokens.
- T-10 startup errors.
- T-11 a VinylDNS 302 is not followed.
- T-12 `/`, `,`, `=`, CRLF → 401 with no probe.
- SSE stream closes on eviction.
- Readiness is cached for 5 s.
- `/.well-known/oauth-protected-resource` → 404.
- Elicitation accept and decline.
- `elicit` with a 2026-07-28-only client fails at connect.

**T-14:** all existing stdio tests and smoke suites pass unchanged.

**Live:** `scripts/smoke_test_http.py` (urllib only).
- Runs on loopback against the quickstart, with two users: `ok` and a second non-admin user (to confirm).
- Shows per-user VinylDNS permissions, and that cross-user tokens are rejected.
- Runs the DNS checks in strict mode: `VINYLDNS_MCP_DNS_ALLOWED_NETS=127.0.0.1/32:19001`,
  `_DNS_CALLER_TARGETS=true`. The quickstart DNS stub is at `127.0.0.1:19001`
  (`scripts/smoke_test_dns.py:22`).
- Also runs a TLS variant with a generated self-signed cert.
- Added as a step in `smoke.yml` after the policy suite.

## 9. Docs and versioning

v0.4.0 is a minor release: additive, and stdio stays the default and unchanged.

- **New `docs/HTTP.md`:** deployment, client header config, TLS and proxy rules, limits, the DNS policy and strict
  mode.
- **`SECURITY.md`:**
  - New layer: "per-request caller keys".
  - **"Secrets handling" says plainly:** stdio never sends the secret over the network. In HTTP mode the secret is
    sent with every request, over TLS, to this server only. This process holds it in memory while it handles the
    request. It is stored in each MCP client's config (Architect B's condition).
  - The DNS address policy, plus a recommendation of **strict mode for multi-tenant servers**.
  - Residual risks (§10), including "port-53 reachability of private addresses through glue, discovered NS or PTR
    follow-up, outside strict mode".
- **Also updated:** `CONFIGURATION.md` (the table, an "HTTP mode" profile, `_ALLOWED_ACCESS_KEYS` as keys mode
  only), `README.md`, `TOOLS.md` (DNS tools over HTTP, `refused_by_policy`), `DEVELOPMENT.md`, `TASKS.md`,
  `PROJECT_STATUS.md`.
- **CHANGELOG `### Added`:** a streamable HTTP transport (`VINYLDNS_MCP_TRANSPORT=http`) where each client sends
  its own VinylDNS keys, so permissions and audit stay per user. Built-in TLS, Host/Origin checks, limits, and a DNS
  address policy for shared servers.
- **Out of scope:**
  - OAuth (a later release, design B and its conditions in `attack.md` §4);
  - per-user policy, mTLS, cert hot reload, multi-instance, `/metrics`, PROXY protocol;
  - task 53;
  - applying `Policy::none()` and the DNS policy to **stdio** (proposed as follow-up tasks).

## 10. Threats

**Defended:**
- keys on the wire;
- confused deputy and fallback to a server key;
- cross-principal and cross-session plans;
- session hijack and SSE replay;
- DNS rebinding and CSRF (also on health routes);
- secret leakage through logs, extensions or dumps;
- DNS SSRF and port scanning;
- API plaintext and redirects;
- key oracle and brute force;
- DoS (body, headers, sessions, plans, rate, per-tool semaphores, probe caps);
- revocation (VinylDNS checks every call, plus eviction);
- prompt injection → write (`token` refused; `elicit` pins the protocol);
- auth-scheme mixing.

**Residual (documented):**
- This process sees active users' secrets in memory.
- Secrets sit in client configs.
- A compromised client, or a loopback terminating proxy, can do whatever the user can.
- Zeroization is best-effort (hyper/h2 buffers).
- VinylDNS has no replay protection and compares signatures in non-constant time.
- Private port-53 reachability outside strict mode.
- Only per-key limiting behind an untrusted proxy.
- Plans are lost on restart; single instance only.
- 2026-07-28 clients have no server-side human gate until task 53.
- The policy is server-wide.
- Zone-existence differences that VinylDNS itself exposes.

## Review record

| Round | Input | What it changed |
|---|---|---|
| 1 | Design A v1 (caller keys) and design B v1 (OAuth 2.1 resource server + AES-GCM key vault), written independently | Two competing architectures |
| 1 | Threat model, written blind: 19 attacks, 23 criteria, tests T-1..T-14 | The acceptance bar both designs were judged against |
| 2 | Attack (`attack.md`): A-1..A-11, B-1..B-12; verdict for A, with 8 required changes | A: DNS SSRF was missing; the limiter caused team-wide lockout behind a proxy; secrets could reach logs on header swap; no API https/redirect rules; `token` mode allowed; loose header format; concurrency; core dumps. B: deferred to a later release (now task 56), `none` mode rejected. |
| 3 | Rebuttal A (`design-a-v2.md`) | Accepted all 8. Modified RC1: private ranges stay allowed for discovered NS and glue, because private primaries are the norm. Modified RC6: minimum length 8, because of `okAccessKey`. Found reqwest already strips `Authorization` cross-host. |
| 3 | Rebuttal B (`rebuttal-b.md`) | Accepted all of B-1..B-12 and conceded the first HTTP release (now v0.4.0) to A. Listed 7 items A must leave room for. Condition: SECURITY.md states the secret now crosses the network. |
| 4 | Final ruling (`final-ruling.md`) | Accepted A v2 with 5 MUSTs: `PrincipalId`/`Owner` everywhere; 400 on Bearer + keys; 401/403 evicts from the known-good set; portless `ALLOWED_NETS` = 53 and caller targets never private by default; health routes behind Host/Origin with a 5 s readiness cache. SHOULDs: N2 slow-down, N3 deny local interfaces, N5 XFF test, C3 residual + strict-mode advice, boundary tests, `HTTP_AUTH=keys`, `CredentialResolver`, `ToolCeiling`, audit principal label, `/.well-known` 404 test. All adopted here. |

## Owner decisions (2026-12-22)

| # | Question | Decision |
|---|---|---|
| 1 | Default port | `8765` (no objection raised) |
| 2 | TLS | In-process rustls, required for any non-loopback bind. No proxy-only mode. |
| 3 | PR split | 2 PRs, as below |
| 4 | Caller-supplied DNS targets over HTTP | Off by default |
| 5 | stdio follow-ups (no redirects, optional DNS address policy) | Added as new tasks 54 and 55; stdio stays unchanged in the task 22 PRs |
| 6 | Release gating | Tasks 26-33 released as v0.3.0 now; task 22 moves to v0.4.0 |

## Implementation plan and tracking

| Sub-task | Content | Size | Files |
|---|---|---|---|
| 22a | Refactor, stdio unchanged: zeroized `Signer`; `VinylDnsClient::with_signer` + `Unauthenticated`; redirect policy hook; `PrincipalId`/`Owner` in `PendingStore` with per-owner caps | ~250 LOC + tests | `signer.rs`, `client.rs`, `pending.rs`, `server.rs` |
| 22b | `AddressPolicy` + `Target` through `dns::query*` and the 6 call sites; caller-target switch and cap; local-interface enumeration | ~300 LOC + tests | `dns.rs`, `server/{dns_check,delegation,fwdrev,lookup}.rs` |
| 22c | Config: `Transport`, `HttpConfig`, `HTTP_AUTH`, all startup rules | ~250 LOC + tests | `config.rs`, `main.rs` |
| 22d | HTTP: listener (hyper-util, rustls), router, health, shutdown, hardening; `CredentialResolver` + `KeysResolver`, cache, known-good set, limiter, registry, `BoundedSessionManager`, semaphores, SSE lifetime; `HttpServer` wrapper, `ToolCeiling`, version pin | ~1 000 LOC + tests | new `src/http/{mod,gate,keys,limits,sessions,handler}.rs`, `server.rs` |
| 22e | E2E tests `tests/http.rs`; live `scripts/smoke_test_http.py` + `smoke.yml` step | ~1 000 LOC | tests, scripts, workflow |
| 22f | Docs: `HTTP.md`, SECURITY, CONFIGURATION, README, TOOLS, DEVELOPMENT, CHANGELOG, tracking | docs | `docs/`, `CHANGELOG.md` |

Total: about 1.8k LOC of code and 1.4k of tests.

**PR split (recommended):**
- **PR 1:** 22a + 22b. Refactor and plumbing; stdio uses `Owner::Local` and `AddressPolicy::Unrestricted`, so
  there is no behaviour change. Also the matching CHANGELOG `Changed` note.
- **PR 2:** 22c + 22d + 22e + 22f. The feature, with its tests and docs.

Each PR gets the twin review required by `CLAUDE.md`. Tracked as 22a–22f in `docs/TASKS.md`; the stdio
follow-ups are tasks 54 and 55, and OAuth is task 56.

## Not verified
- Which MCP clients send custom headers on GET and DELETE (if one doesn't, it gets a 401).
- MSRV and `cargo deny` for the new dependencies, including the interface-enumeration crate (not yet chosen) and
  `rustix`.
- The cost of cloning `VinylDnsServer` per call.
- Whether the quickstart has a second non-admin user for the two-user smoke test. It has `supportUserAccessKey`,
  but that is a support user, which bypasses zone access checks; the test may need to create a normal user.
