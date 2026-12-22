# Task 22 design A v2: streamable HTTP with caller-supplied VinylDNS keys

Architect A, after the red-team round (`attack.md`, `threat-model.md`). Design only; nothing in any repo changed.
Code refs: `vinyldns-mcp` main at `ffc78b6`; rmcp 3.16.0 (`~/.cargo/registry/src/*/rmcp-3.16.0`); reqwest 0.13.5;
VinylDNS 0.20.2 (the VinylDNS source tree).

## Changes from v1

| Finding / required change | Decision | What changed |
|---|---|---|
| RC1 / A-1 DNS SSRF | **Accepted, with one modification** | New §4 "Outbound DNS address policy". One type-enforced choke point (`dns::query*`). **Port 53 only** for every non-operator target. An always-deny set applies to all targets: loopback, link-local/metadata, unspecified, multicast, broadcast, CGNAT metadata. Caller-supplied targets are **off by default** over HTTP; when enabled they are capped at 10. **Modified:** RFC 1918/ULA stay **allowed by default for discovered NS and glue**, because private nameservers are the normal VinylDNS deployment. `VINYLDNS_MCP_DNS_ALLOWED_NETS` turns on strict mode. Evidence and argument in §4. |
| RC2 / A-2 limiter behind a proxy | **Accepted** | Failure limits never apply to a key pair already proven valid (the 24 h "known-good" set). Buckets are keyed per access-key HMAC, plus per IP only when that IP is real (direct, or from `X-Forwarded-For` via `VINYLDNS_MCP_HTTP_TRUSTED_PROXIES`). Global probe semaphore and probe rate. §2.4. |
| RC3 / A-3 secret in logs | **Accepted** | Before validation, raw header values are never logged; only `HMAC(k, access)[..8]` is. Session IDs and tokens are logged as SHA-256 prefixes (also fixes v1 logging session IDs and 8 token chars, criterion 16). §7. |
| RC4 / A-4 API transport | **Accepted** | In HTTP mode a non-loopback `http://` API URL is a startup error. The VinylDNS client uses `redirect::Policy::none()` in HTTP mode. reqwest already strips `Authorization` on cross-host, cross-port or cross-scheme redirects (`reqwest-0.13.5/src/redirect.rs:239-251`), so F16 was not a key leak. Turning redirects off is defence in depth and stops POST→GET rewrites. Stdio keeps today's behaviour; follow-up task proposed. §1.6. |
| RC5 / A-5 `token` mode | **Accepted** | `token` + writes over HTTP is a startup error unless `VINYLDNS_MCP_HTTP_ALLOW_TOKEN_CONFIRMATION=unsafe`. `auto` logs a startup warning. `elicit` keeps dropping 2026-07-28 (red team verified this: rmcp `handler/server.rs:126-136`). §5. |
| RC6 / A-6 header format | **Accepted, bounds changed** | The access key must match `^[A-Za-z0-9]{8,128}$`, checked before any probe. Not `{16,64}`, because the quickstart's own users have 11-char keys (`okAccessKey`, `scripts/smoke_test.py:18`). VinylDNS generates 20 (`User.scala:76`). The secret must be printable ASCII without spaces, 8–128 chars; it is never placed in a header we emit. §2.2. |
| RC7 / A-7, A-8 concurrency, SSE lifetime | **Accepted** | 8 in-flight requests per principal. Separate semaphores for DNS checks (global 8 / 2 per principal) and `wait_for_change` (global 32 / 4 per principal). Standalone GET streams close when their `fp` is evicted or after 1 h. §1.7, §2.5. |
| RC8 core dumps | **Accepted** | HTTP mode sets `RLIMIT_CORE=0` and, on Linux, `PR_SET_DUMPABLE=0` via `rustix`'s safe wrappers (the crate has no `unsafe` today). Windows: no-op, documented. §7. |
| A-9 probe amplification | **Accepted** | Covered by RC2 and RC6. |
| A-11 gaps | **Accepted** | The registry is written before the initialize response is returned. `close_session` removes the binding and purges plans. A client that omits the headers on GET/DELETE gets a 401 and never a fallback. §2.3, §3. |
| Take from B | **Accepted** | B's audit event set (§7). Owner wording for session/stateless plans. Task-53 `requestState` bound to owner (§5). |

## 0. Why per-caller keys

VinylDNS's API has one authentication mode: SigV4-style HMAC with per-user keys. `ProductionVinylDNSAuthenticator`
is the only `VinylDNSAuthenticator` (`VinylDNSAuthentication.scala:42-150`), and OIDC exists only in the portal.
There is no impersonation, no whoami and no key-issuing API (red team confirmed). So a shared server either holds the
caller's keys when it calls VinylDNS, or one shared key, which breaks SECURITY.md layer 1.

Design A holds the caller's keys for the duration of one request and stores none. VinylDNS stays the only authority.
The cost: the secret now reaches this process over TLS, where today it never leaves the user's machine. The red team
accepted that cost, provided SECURITY.md states it plainly (A-10).

## 1. Transport

1. **Crates.** rmcp feature `transport-streamable-http-server` (rmcp `Cargo.toml:192-196`), still with
   `default-features = false`. Plus `hyper` 1, `hyper-util` (`server-auto`, `service`, `tokio`), `http`,
   `http-body-util`, `tokio-rustls` 0.26, `rustls-pki-types` (PEM), `zeroize`, `tokio-util`, `rustix`
   (`process`, unix only). No axum. All licences are allowed by `deny.toml`. MSRV 1.89 and `cargo deny` are
   unverified until the lockfile is updated.
2. **Service.** `StreamableHttpService::new(factory, Arc<BoundedSessionManager>, cfg)` (`tower.rs:1635`).
   - The factory has no arguments (`tower.rs:1516`).
   - It runs per session, and per request on 2026-07-28 (`tower.rs:228-233`, F12).
   - So it returns a cheap `HttpServer { template: Arc<VinylDnsServer>, state: Arc<HttpState> }`, and identity
     comes from the request (§3).
3. **Sessions.** `legacy_session_mode: true` (default, `tower.rs:344`): older clients keep sessions and elicitation.
   Nothing depends on a session existing. `session_store` stays `None` (no restore, no client-chosen IDs).
4. **Routes.**
   - `POST|GET|DELETE /mcp` → gate → rmcp.
   - `GET /healthz` (liveness), `GET /healthz?ready` (calls VinylDNS's unauthenticated `GET /status`,
     `StatusRouting.scala:68`).
   - Everything else → 404.
5. **Bind and TLS.**
   - `VINYLDNS_MCP_HTTP_BIND` defaults to `127.0.0.1:8765`.
   - A non-loopback bind (including `0.0.0.0`/`::`) **requires** `VINYLDNS_MCP_HTTP_TLS_CERT` and `_TLS_KEY`
     (in-process rustls: TLS ≥ 1.2, ALPN h2/http1.1). There is no override.
   - On loopback, TLS is optional (local use, or a terminating proxy on the same host or pod).
   - Off-host proxies must use TLS passthrough. Reason: the request carries a raw secret, so this process, not
     proxy config, guarantees encryption. Cert reload means a restart.
6. **API transport (RC4).**
   - In HTTP mode, `Config` rejects an `http://` `VINYLDNS_API_URL` whose host is not loopback. Today that is
     only a warning (`config.rs:238-244`, `main.rs:61-63`).
   - The client builder (`client.rs:61-65`) adds `.redirect(reqwest::redirect::Policy::none())` in HTTP mode. A 3xx
     is returned as an `ApiError::Status`.
7. **Host / Origin.**
   - Loopback binds keep rmcp's loopback `allowed_hosts` (`tower.rs:347`).
   - Non-loopback binds require `VINYLDNS_MCP_HTTP_ALLOWED_HOSTS`. `disable_allowed_hosts()` is never called.
   - `enforce_origin_validation()` (`tower.rs:378`) with `VINYLDNS_MCP_HTTP_ALLOWED_ORIGINS` (default empty): any
     present `Origin` that is not listed → 403.
   - rmcp also requires JSON `Content-Type` (`tower.rs:2255-2275`), which forces a preflight.
   - Credentials travel in custom headers, which browsers never attach on their own. We never send
     `WWW-Authenticate`.
8. **Limits.**
   - Body: `VINYLDNS_MCP_HTTP_MAX_BODY_BYTES` defaults to 1 MiB; rmcp returns 413 while streaming
     (`server_side_http.rs:238`). 1000-change batches need about 200 KB, so 256 KiB is possible but tight; 1 MiB
     is the documented ceiling (criterion 5 MUST).
   - Headers: header read timeout 10 s, h2 `max_header_list_size` 16 KiB, keep-alive idle timeout 60 s.
   - Sessions:
     - `BoundedSessionManager` wraps `LocalSessionManager` (trait `session.rs:90`), with 100 sessions in total and
       10 per principal.
     - The gate pre-checks the counts and answers 503 itself, because rmcp maps a `create_session` error to 500
       (`tower.rs:2425-2428`).
     - Idle timeout is `SessionConfig.keep_alive` = 900 s, init timeout 60 s, `sse_keep_alive` 15 s.
   - Rate: per-principal token bucket, 20 req/s, burst 40.
   - Concurrency: 8 in flight per principal, 64 global (`tower::limit::ConcurrencyLimit`).
   - DNS-check tools: semaphore of 8 global / 2 per principal. `wait_for_change` (max 300 s, `wait.rs:27`): 32
     global / 4 per principal. Waiting for a permit times out after 5 s with a tool error ("server busy").

## 2. Identity and credentials

### 2.1 Wire
`X-VinylDNS-Access-Key` and `X-VinylDNS-Secret-Key` go on **every** HTTP request: initialize, POST, GET stream and
DELETE. `Authorization` is left free for a later OAuth mode (design B, v0.4.0).

### 2.2 Gate, in order, before rmcp sees the request (`src/http/gate.rs`)
1. Exempt `/healthz`. Then run the Host/Origin checks (rmcp also runs them).
2. Read and validate the headers:
   - Both headers must be present exactly once.
   - Access key: `^[A-Za-z0-9]{8,128}$`. Secret: `^[\x21-\x7E]{8,128}$`.
   - Any failure → **one generic 401** (`{"error":"invalid VinylDNS credentials"}`), the same body for missing,
     malformed, unknown key or wrong secret (A11, T-12).
   - VinylDNS's distinct messages (`VinylDNSAuthentication.scala:114,146,164`) never reach the client.
3. Move the values into `Zeroizing<String>`, **remove both headers from `Parts`**, and insert a `Caller` into
   `parts.extensions`. rmcp copies `Parts` into handler context (`tower.rs:1457-1510`), so the secret never gets
   there.
4. Compute `fp = HMAC-SHA256(k_proc, access ‖ 0x00 ‖ secret)` (random per-process key) and
   `ak_tag = HMAC(k_proc, access)[..8]`.
5. Validation cache: `fp → valid_until`, TTL `VINYLDNS_MCP_HTTP_AUTH_CACHE_SECS` (default 60), LRU of 10 000.
   - On a hit, continue.
   - On a miss, check the limiter (§2.4), then run one signed probe, `GET groups?maxItems=1` (the same call
     `check_connection` makes, `server.rs:706-716`). Probes are single-flight per `fp`.
   - 2xx: cache the `fp` and add it to the known-good set.
   - 401/403: generic 401, and count a failure.
   - Network error or 5xx: 503, nothing cached and no failure counted.
6. Optional `VINYLDNS_MCP_HTTP_ALLOWED_ACCESS_KEYS`: other keys get the same generic 401, before the probe. This
   step comes right after step 2.
7. Session binding (§2.3).

### 2.3 Session ↔ principal
- The registry maps `session_id → fp`.
- On a response to initialize that carries a new `Mcp-Session-Id`, the gate registers it **before** returning the
  response future's result. No later request can name that ID before the client has received it, so there is no
  race.
- A request carrying `Mcp-Session-Id` that is not registered to the same `fp` gets 404, the same as an unknown
  session. This covers POST, GET (including `Last-Event-ID` resume, F11/T-6) and DELETE.
- `BoundedSessionManager::close_session` (also called on idle expiry, `tower.rs:1830`) removes the binding and
  purges that session's plans.

### 2.4 Limiter (RC2)
- **Known-good set:** `fp → last_valid`, kept 24 h, LRU of 10 000, holding only HMACs.
  - A request whose `fp` is cached or known-good is **never** subject to failure buckets.
  - An attacker cannot lock a user out without that user's secret: a victim whose 60 s cache entry lapsed is
    re-probed past the limiter.
- **Failure buckets** apply only to unknown `fp`s:
  - per `ak_tag`: 10 failures per 5 min, then that access key's *unknown* secrets get 429 for 5 min;
  - per client IP: 20 per 5 min, only when the IP is real.
- **Client IP:**
  - It is the TCP peer.
  - If the peer is in `VINYLDNS_MCP_HTTP_TRUSTED_PROXIES` (CIDRs, default empty), use the right-most
    `X-Forwarded-For` entry that is not a trusted proxy.
  - With a proxy but no trusted list, there is no per-IP bucket at all. So there is no team-wide lockout, which
    fixes A-2.
- **Global probe limits:** at most 4 concurrent probes and 10 probes/s. Over that → 503 with `Retry-After`.
  Known-good re-probes use 2 reserved permits, so a probe flood can't block real users (A-9).
- **Residual:** behind an untrusted-list proxy, failures are limited per access key only. An attacker rotating
  random access keys costs one VinylDNS request each, bounded at 10/s globally.

### 2.5 Secrets in memory, rotation, streams
- **Memory:**
  - The secret lives only in the request-scoped `Caller` and the per-request `Signer`.
  - `Signer.secret_key` becomes `Zeroizing<String>` (`signer.rs:48`), and the `AWS4{secret}` buffer
    (`signer.rs:88`) plus intermediate keys are zeroized.
  - The cache, known-good set, registry, plan store and logs hold no secret.
  - The shared `reqwest::Client` is reused; `VinylDnsClient::with_signer` is added.
- **Rotation and revocation:**
  - VinylDNS re-authenticates every call and rejects locked accounts (`VinylDNSAuthentication.scala:155-165`), so
    the cache grants no authority.
  - A VinylDNS 401 during a call evicts the `fp`.
  - New keys mean a new `fp`, so the user's old sessions and plans are orphaned (intended).
- **Standalone GET streams (A-8):** the gate wraps the SSE body so it ends when its `fp` is evicted or after 1 h,
  whichever comes first. The client reconnects and is re-authenticated.
- **No fallback:** HTTP mode refuses to start if `VINYLDNS_ACCESS_KEY` or `VINYLDNS_SECRET_KEY` is set.

## 3. Isolation

- **Per-caller client.** `HttpServer: ServerHandler`.
  - `get_info`, `list_tools` and `get_tool` delegate to the template.
  - `call_tool` reads `Caller` from `ctx.extensions → Parts.extensions`, then runs on
    `template.for_caller(client, owner)`. This is a clone; `VinylDnsServer` is `Clone` (`server.rs:440-451`).
  - A missing `Caller` is an internal error (fail closed).
  - The template's client is `Unauthenticated`, and its `send` always errors.
  - `ctx.peer` passes through, so elicitation reaches the right client.
- **Plans.**
  - In HTTP mode there is one shared `PendingStore` (today there is one per server, `server.rs:689`, with a global
    cap of 100, `pending.rs:18`).
  - Each entry carries an owner, `Owner { fp, session: Option<SessionId> }`. A plan made in a session is
    confirmable only in that session. A plan made statelessly (2026-07-28) is confirmable only by stateless
    requests with the same `fp`.
  - `peek`, `take`, `discard` and `list` take `&Owner`. A non-owner gets the identical `NotFound` (T-4), and the
    plan stays pending.
  - Caps: 20 per owner, 1000 in total.
  - Stdio uses `Owner::Local`, so behaviour there is unchanged.
  - The confirm request's keys sign the write. Owner match on `fp` means those are the creator's keys (criterion 12,
    red team agreed). Plans hold no secret.
- **Caches.**
  - `ZoneCache` (`server.rs:638`), `LookupCache` (`server.rs:1428`) and `DelegationCtx` are per call.
  - The DNS resolver is per call.
  - Nothing crosses principals.
- **Server-wide settings.** Policy file, tool allowlist and writes/admin flags are set by the operator. VinylDNS
  ACLs stay the per-user control. Docs recommend a separate admin instance, optionally with
  `_ALLOWED_ACCESS_KEYS`. Nothing in a request can widen tools, policy, API URL or signing scope.

## 4. Outbound DNS address policy (RC1)

**Feasibility.** Every packet the DNS tools send goes through `dns::query_message` / `dns::query`
(`dns.rs:240`, `:283`). The call sites are:
- `dns_check.rs:193`;
- `delegation.rs:190,192,254,470`;
- `fwdrev.rs:257`.

Targets come from four sources:

| Source | Code | Port |
|---|---|---|
| Caller `nameservers` / `nameserver_addresses` | `dns_check.rs:100-105`, `:396-401`; `dns.rs:537-556` | any |
| Operator `VINYLDNS_MCP_DNS_NAMESERVERS` | `dns_check.rs:139` | any |
| Discovered NS (system resolver) | `dns.rs:568-590`; `delegation.rs:217-226`; `lookup.rs:540` | always 53 (`dns.rs:589`, `delegation.rs:226`) |
| VinylDNS glue, which users can write | `delegation.rs:208-226`, `:373-395` | always 53 |

PTR and A data are only query *names*, never targets. The system resolver itself is operator configuration and is
not a target. So the policy can be enforced by type:
- `dns::query*` take a `Target`;
- a `Target` can only be built by `AddressPolicy::admit(addr, Origin)`;
- a code path that forgets the check does not compile.

**Policy (HTTP mode; stdio keeps today's behaviour, because the user is querying from their own machine):**

| Rule | Caller-supplied | Discovered NS / glue | Operator config |
|---|---|---|---|
| Enabled | **off by default**; `VINYLDNS_MCP_HTTP_DNS_CALLER_TARGETS=true` turns them on | yes | yes |
| Cap | ≤ 10 entries, ≤ 10 resolved addresses total (T-7) | existing caps (`MAX_DELEGATIONS` 200, budget 60 s) | operator's choice |
| Port | 53, unless `addr:port` is in `VINYLDNS_MCP_DNS_ALLOWED_NETS` | 53 by construction | any |
| Always deny (after resolution; IPv4-mapped and NAT64 `64:ff9b::/96` normalised first) | yes | yes | no (trusted) |
| RFC 1918 / ULA `fc00::/7` / CGNAT | allowed only if in `_ALLOWED_NETS` | **allowed by default**; when `_ALLOWED_NETS` is set, *all* non-operator targets must fall in it (strict mode) | — |

The always-deny set:
- `127.0.0.0/8`, `::1`;
- `0.0.0.0/8`, `::`;
- `169.254.0.0/16`, `fe80::/10`;
- `fd00:ec2::254`, `100.100.100.200`;
- `224.0.0.0/4`, `ff00::/8`;
- `255.255.255.255`;
- the bind address.

`_ALLOWED_NETS` entries can re-allow a denied range explicitly, for example `127.0.0.1/32:19001` for the
quickstart.

Other rules:
- A host-name target is resolved once, checked, and queried at exactly that address. The code already resolves to
  a `SocketAddr` before querying (`dns_check.rs:144`), so no second lookup can rebind it.
- A refused target becomes a uniform `{"status":"refused_by_policy"}` before any packet is sent. No "unreachable vs
  garbled" signal is given for it.

**Why private ranges stay allowed for NS and glue (the one change I modify).**
- VinylDNS's normal deployment manages internal zones on private-address primaries. The DNS tools exist to compare
  VinylDNS with those servers (`docs/CONFIGURATION.md`, `VINYLDNS_MCP_DNS_NAMESERVERS` notes on hidden primaries
  and split horizon).
- Denying RFC 1918 by default would make `check_zone_dns`, `check_delegations` and `check_forward_reverse` report
  every internal nameserver as refused, out of the box.
- What remains once port 53 is fixed: a user who can write glue in a zone they control can learn whether a private
  address answers DNS on port 53. No other port, payload or service is reachable. The metadata and loopback targets
  the red team cited (`169.254.169.254:80`, `10.0.0.5:6379`) are blocked by the deny set or the port rule.
- I judge that residual Low. Operators who disagree set `_ALLOWED_NETS` to their nameserver ranges (strict mode).
- The live quickstart test runs in strict mode to prove it works.

## 5. Confirmation over HTTP

- **Pre-2026-07-28 clients (sessions):** elicitation works over the POST's SSE stream to that session's peer.
- **2026-07-28 clients (stateless):** `forbids_server_requests` (`server.rs:590`). `elicit` refuses; `auto` falls
  back to the client's tool approval.
- **`elicit` in HTTP mode:** `HttpServer::supported_protocol_versions` omits 2026-07-28. Clients that speak both
  versions negotiate 2025-11-25 and keep elicitation; new-only clients fail at connect. The red team verified this
  holds on the stateless path (rmcp `handler/server.rs:126-136,470-488`, `tower.rs:497-504`).
- **`token` + writes over HTTP:** startup error unless `VINYLDNS_MCP_HTTP_ALLOW_TOKEN_CONFIRMATION=unsafe` (RC5).
- **`auto` + writes over HTTP:** startup warning that, for 2026-07-28 clients, "the client's tool approval prompt
  is the only human gate".
- **Docs:** recommend `elicit` for team servers.
- **Task 53 (later):** the HMAC'd `requestState` must include `Owner`, the token and `exp`, so a cross-user or
  replayed state is rejected (taken from B).

## 6. Configuration

| Variable | Default | Notes |
|---|---|---|
| `VINYLDNS_MCP_TRANSPORT` | `stdio` | `stdio` \| `http` |
| `VINYLDNS_MCP_HTTP_BIND` | `127.0.0.1:8765` | Non-loopback requires TLS |
| `VINYLDNS_MCP_HTTP_TLS_CERT` / `_TLS_KEY` | – | PEM; both or neither; warn if the key is group/world readable |
| `VINYLDNS_MCP_HTTP_ALLOWED_HOSTS` | loopback | Required off loopback |
| `VINYLDNS_MCP_HTTP_ALLOWED_ORIGINS` | empty (any `Origin` rejected) | |
| `VINYLDNS_MCP_HTTP_ALLOWED_ACCESS_KEYS` | – | Set-but-empty is an error (`config.rs:113-123` convention) |
| `VINYLDNS_MCP_HTTP_TRUSTED_PROXIES` | – | CIDRs whose `X-Forwarded-For` is honoured |
| `VINYLDNS_MCP_HTTP_MAX_BODY_BYTES` | `1048576` | Max 1 MiB |
| `VINYLDNS_MCP_HTTP_MAX_SESSIONS` | `100` | 10 per principal |
| `VINYLDNS_MCP_HTTP_SESSION_IDLE_SECS` | `900` | |
| `VINYLDNS_MCP_HTTP_RATE_LIMIT` | `20` | req/s per principal, burst ×2 |
| `VINYLDNS_MCP_HTTP_AUTH_CACHE_SECS` | `60` | `0` = probe every request |
| `VINYLDNS_MCP_HTTP_MAX_PENDING` | `1000` | 20 per owner |
| `VINYLDNS_MCP_HTTP_DNS_CALLER_TARGETS` | `false` | Allow caller `nameservers`/`nameserver_addresses` |
| `VINYLDNS_MCP_DNS_ALLOWED_NETS` | – | `cidr[:port]` list; re-allows denied ranges and turns on strict mode |
| `VINYLDNS_MCP_HTTP_ALLOW_TOKEN_CONFIRMATION` | – | Must be the literal `unsafe` |

- Stdio-only: `VINYLDNS_ACCESS_KEY`, `VINYLDNS_SECRET_KEY`. Both are forbidden in HTTP mode.
- Any `VINYLDNS_MCP_HTTP_*` variable in stdio mode is a startup error.
- `VINYLDNS_MCP_DNS_ALLOWED_NETS` is accepted in both modes but enforced only over HTTP. Stdio logs a note.
- `Config` gains `transport` and `http: Option<HttpConfig>`. The keys become `Option`.
- `--help` (`main.rs:7-32`) lists the new variables.

## 7. Operations

- **Audit** (`target = "vinyldns_mcp::audit"`, JSON lines, structured fields only; B's event set):
  - `auth_fail{reason_class, ak_tag, ip}`;
  - `tool_call{access_key, session_hash, ip, tool, outcome}`;
  - `plan_created/confirmed/applied/declined{access_key, session_hash, token_hash, kind, zone, change_id}`;
  - `dns_refused{access_key, origin, addr}`.

  `access_key` appears only after VinylDNS has accepted it. Before that, only `ak_tag` is logged (RC3). Session
  IDs and tokens are SHA-256 prefixes. No headers, previews, secrets or signatures. VinylDNS's own audit stays per
  user.
- **Log hygiene:**
  - The default filter in HTTP mode is `info,rmcp=warn`. rmcp logs messages only at `trace` (`tower.rs:1700`),
    and those messages can contain TSIG keys, so the docs warn against it.
  - `Debug` of `Caller`, `Signer` and `Config` redacts secrets.
  - Outgoing signed headers are never logged: VinylDNS has no freshness check (`Aws4Authenticator.scala:98-133`),
    so a logged signature can be replayed.
- **Process hardening (RC8):** in HTTP mode, `setrlimit(RLIMIT_CORE, 0)`, plus `prctl(PR_SET_DUMPABLE, 0)` on
  Linux, via `rustix`. A failure is logged as a warning, not a startup failure.
- **Shutdown:** SIGTERM/SIGINT cancels `cancellation_token` (`tower.rs:241-244`) and drains in-flight work for up
  to 10 s. Plans are lost, as documented.
- **Metrics:** out of scope.

## 8. Testing

**Unit:**
- header regexes and the generic 401;
- `fp` and `ak_tag`;
- cache, known-good set and limiter: a victim with a known-good `fp` passes while its `ak_tag` bucket is
  exhausted; no per-IP bucket without trusted proxies; `X-Forwarded-For` parsing;
- `Owner` matching and caps;
- `AddressPolicy`: every deny range, the mapped/NAT64 forms, port rule, strict mode, re-allow, cap;
- config validation: non-loopback without TLS, remote `http://` API, `token` + writes, env keys in HTTP mode,
  HTTP variables in stdio mode;
- redaction.

**E2E in process** (`tests/http.rs`; rmcp dev feature `transport-streamable-http-client-reqwest`; wiremock
VinylDNS; local UDP/TCP DNS stub):
- T-1 Host/Origin;
- T-2 401 on initialize, POST, GET and DELETE, with the session count unchanged;
- T-3 session with another user's keys, or with no keys → 404/401;
- T-4 cross-user and cross-session list/confirm/discard → `NotFound`, and the plan survives;
- T-5 the write is signed with the creator's access key;
- T-6 `Last-Event-ID` resume by another principal → 404;
- T-7 caller targets `127.0.0.1`, `[::1]:53`, `169.254.169.254`, `10.0.0.1:6379`, a host resolving to
  `127.0.0.1`, and 11 entries are all refused, and the DNS stub receives **zero packets**;
- a planted-glue case: a glue A record pointing at `127.0.0.1` and at `10.0.0.1` with strict mode on is refused;
- T-8 413, session cap 503, slow headers closed, `wait_for_change` permits exhausted → "busy";
- T-9 a capture at `trace` contains no secret, signature, raw session ID or token; swapped headers log only
  `ak_tag`;
- T-10 startup errors;
- T-11 a VinylDNS 302 is not followed;
- T-12 a `/`, `,`, `=` or CRLF in the access key → 401 with no probe, and wrong-key and unknown-key bodies are
  byte-identical;
- an SSE stream closes after `fp` eviction;
- elicitation accept and decline;
- `elicit` makes a 2026-07-28-only client fail at connect.

**T-14:** the existing stdio tests and the smoke tests run unchanged.

**Live:**
- `scripts/smoke_test_http.py` (urllib only) against the quickstart. It runs over loopback in HTTP mode, as two
  users (`ok`, plus `dummy` if the quickstart has it; to check).
- It proves VinylDNS enforces per-user permissions and that cross-user tokens are rejected.
- It runs the DNS checks in strict mode with `VINYLDNS_MCP_DNS_ALLOWED_NETS=127.0.0.1/32:19001` and
  `_DNS_CALLER_TARGETS=true`. The quickstart BIND is at `127.0.0.1:19001`, `scripts/smoke_test_dns.py:22`.
- A step goes in `smoke.yml` after the policy suite (`smoke.yml:56`).
- A TLS variant uses a self-signed cert generated in the test.

## 9. Docs and versioning

v0.3.0 is a minor release: additive, and stdio stays the unchanged default.
- New `docs/HTTP.md`: deployment, client header config, proxy rules, the DNS policy and strict mode, limits.
- `CONFIGURATION.md`, `README.md` and `TOOLS.md` (DNS tools: caller targets over HTTP, `refused_by_policy`).
- `DEVELOPMENT.md`, `TASKS.md` and `PROJECT_STATUS.md`.
- `SECURITY.md`:
  - new layer "per-request caller keys";
  - amend "never sent over the network" to "stdio: never; HTTP: only to this server, over TLS";
  - the DNS address policy;
  - the residuals below.
- CHANGELOG `### Added`: "Streamable HTTP transport (`VINYLDNS_MCP_TRANSPORT=http`)". Each client sends its own
  VinylDNS keys, so permissions and audit stay per user. Also: built-in TLS, Host/Origin checks, limits, and a DNS
  address policy for shared servers.

Out of scope for v0.3.0:
- OAuth (design B, v0.4.0, on `Authorization`);
- per-user policy;
- mTLS;
- cert hot reload;
- multi-instance (`session_store`);
- `/metrics`;
- PROXY protocol;
- task 53;
- `redirect::Policy::none()` and the DNS policy for **stdio**. Propose a follow-up task: the risk there is the
  user's own.

## 10. Threats

**Defended:**
- keys on the wire (TLS required off loopback);
- confused deputy and fallback (no server key; the template client fails closed);
- cross-principal and cross-session plans (`Owner`, uniform `NotFound`);
- session hijack and SSE replay (keys on every request, session bound to `fp`);
- rebinding and CSRF (Host, Origin, JSON content type, custom headers, no challenge);
- secret leakage (headers stripped, redaction, zeroize, no secret at rest, no core dumps);
- DNS SSRF and port scanning (type-enforced policy, port 53, deny set, caller targets off, cap);
- API redirection and plaintext (startup error, no redirects);
- key oracle and brute force (generic 401, strict format, limiter, probe caps);
- DoS (body, header, session, pending, rate, per-principal and per-tool semaphores, idle timeouts);
- revocation (VinylDNS checks every call; `fp` eviction closes streams);
- injection → write without a human (`token` refused; `elicit` pins the protocol).

**Residual (accepted, documented):**
- this process sees active users' secrets in memory, and the secret sits in each client config (as today);
- a compromised client or loopback proxy;
- zeroization is best-effort (hyper and h2 buffers);
- VinylDNS replay and its non-constant-time compare (upstream);
- the private-network port-53 DNS oracle through glue, outside strict mode;
- per-access-key-only limits behind an untrusted proxy;
- plans lost on restart, single instance only;
- 2026-07-28 clients have no server-side human gate until task 53;
- the policy is server-wide;
- zone-existence differences that VinylDNS itself exposes.

## 11. Implementation plan

1. Signer/client: `Zeroizing`, `with_signer`, `Unauthenticated`, redirect policy (~100 LOC).
2. `PendingStore` owners and caps; stdio `Owner::Local` (~120 LOC + tests).
3. `AddressPolicy` + `Target` type through `dns::query*` and the 6 call sites; the caller-target switch and cap
   (~250 LOC + tests; `dns.rs`, `server/{dns_check,delegation,fwdrev,lookup}.rs`).
4. Config: `Transport`, `HttpConfig`, every startup rule (~250 LOC + tests).
5. `for_caller` + the `HttpServer` wrapper, and the `supported_protocol_versions` pin (~150 LOC).
6. Gate: headers, cache and known-good set, limiter, probe semaphore, registry, `BoundedSessionManager`, stream
   lifetime, semaphores (~600 LOC + tests; `src/http/`).
7. Listener: hyper-util, rustls, routes, health, shutdown, process hardening (~220 LOC; `main.rs`).
8. E2E tests (~650 LOC), live smoke script + `smoke.yml` (~300 LOC).
9. Docs, CHANGELOG, tracking; twin review per `CLAUDE.md`.

About 1.7k LOC of code and 1.3k of tests, in 3 PRs:
- steps 1–3: refactor with stdio behaviour unchanged;
- step 4 onward: the feature.

## Not verified
- Which MCP clients send custom headers on GET and DELETE. If one doesn't, the gate answers 401 (loudly).
- MSRV and `cargo deny` for the new direct deps, especially `rustix`.
- The cost of cloning `VinylDnsServer` per call.
- Whether the quickstart has a second non-admin user for the two-user smoke test.
