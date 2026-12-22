# Task 22 — Design B: streamable HTTP with OAuth 2.1 (MCP authorization) and a server-side key vault

Architect B. Design only; nothing in either repo was changed. Line references are to
`vinyldns-mcp` main @ 5938f11, VinylDNS 0.20.2 @ d0aea44, and `rmcp-3.16.0` in
`~/.cargo/registry`. **[mem]** marks claims from memory that I didn't check here.

## 0. Summary

- The MCP server becomes an **OAuth 2.1 protected resource** (MCP authorization spec,
  RFC 9728 metadata, RFC 8707 audience-bound tokens). Clients only ever hold **short-lived
  IdP access tokens**. VinylDNS secret keys **never travel over the network** after a
  one-time enrolment. This keeps the promise in `docs/SECURITY.md` ("The secret key ...
  is never sent over the network"), which the per-client-header approach breaks on every
  request.
- VinylDNS has **no impersonation and no API for issuing keys** (§3.1). So the only honest
  way to act as a user is to hold that user's own key pair. The server keeps the keys in an
  **AEAD-encrypted vault** (AES-256-GCM via `aws-lc-rs`, which is already in the tree),
  filled by **user self-enrolment**, keyed by `(iss, sub)`.
- Everything per user is bound to the authenticated principal: VinylDNS client, sessions,
  pending plans, confirmation tokens, rate limits, the tool set (scopes) and the audit log.
- This design is **bigger** than Design A: about 3.2k lines including tests, and three new
  direct crates. It also needs an IdP that MCP clients can register with. §8 splits it so
  that v0.3.0 ships a safe core.

## 1. Transport

**rmcp features.** Add `transport-streamable-http-server` (rmcp `Cargo.toml` features:
it pulls `server-side-http`, `transport-streamable-http-server-session` and `tower`).
rmcp's `auth*` features are **client-only**: `transport/auth.rs:12-18` imports the
`oauth2` client types, and there is no server-side bearer validation, protected-resource
metadata handler or `WWW-Authenticate` builder for servers. All of that is ours.

**HTTP stack.** Use `hyper` 1 (`server`, `http1`) and `hyper-util` (`server`, `service`,
`tokio`). Both are already in `Cargo.lock` (hyper 1.13.1, hyper-util 0.1.22, MSRV 1.85)
through reqwest, so adding the features adds no new crates. Use `tower` 0.5.3 (already
transitive) for the middleware. No axum: there are only five routes.
`StreamableHttpService::new(factory, LocalSessionManager, cfg)` (`tower.rs:1635-1653`)
serves `/mcp`.

**Routes:**

| Route | Auth | Purpose |
|---|---|---|
| `POST/GET/DELETE /mcp` | bearer | MCP |
| `GET /.well-known/oauth-protected-resource` and `GET /.well-known/oauth-protected-resource/mcp` | none | RFC 9728 metadata |
| `PUT/GET/DELETE /enrolment` | bearer, scope `vinyldns:enrol` | key vault (§3) |
| `GET /healthz`, `GET /readyz` | none | ops, no body detail |

**Sessions.**
- Keep `legacy_session_mode = true` (`tower.rs:227-234`), so clients on protocols before
  2026-07-28 get stateful sessions, and elicitation over SSE still works (§5). Requests on
  2026-07-28 are always stateless (SEP-2567, same lines).
- In stateless mode rmcp calls the service factory **for every request**
  (`get_service()` at `tower.rs:1820`, `2513`). So all per-user state (pending store, client
  cache, rate limiter) must live in a shared `Arc<AppState>`, not in `VinylDnsServer`.
  Today `PendingStore` is created per instance in `server.rs:692`; in HTTP mode it becomes
  one global store.
- `SessionConfig::keep_alive` is 5 min by default (`session/local.rs:1352-1370`). rmcp has
  no limit on the number of sessions, so our layer adds caps: 8 sessions per principal and
  1000 in total, answering `429` beyond that.
- **Session ↔ principal binding.** Our layer records the `Mcp-Session-Id` that rmcp returns
  on `initialize` against the caller's principal. A later request on that session with a
  different `(iss, sub)` gets `403`. Without this, a leaked session ID plus the attacker's
  own valid token would let the attacker ride the victim's session.

**Bind address and TLS.**
- `VINYLDNS_MCP_HTTP_BIND` defaults to `127.0.0.1:8484`.
- TLS is **in-process and optional**, through `tokio-rustls` 0.26.6 (already in the tree):
  `VINYLDNS_MCP_HTTP_TLS_CERT`/`_KEY`. The recommended deployment is a reverse proxy.
- The server **refuses to start** with a non-loopback bind and no TLS unless
  `VINYLDNS_MCP_HTTP_TLS=proxy` states that a proxy terminates TLS. The MCP spec requires
  HTTPS for authorization endpoints, and bearer tokens over plain HTTP are stealable.

**Host and Origin checks.**
- rmcp's `allowed_hosts` defaults to loopback (`tower.rs:245-254`, `341-353`). We set it
  from `VINYLDNS_MCP_HTTP_ALLOWED_HOSTS`; it is required for a non-loopback bind.
- We call `enforce_origin_validation()` (`tower.rs:378-381`) with
  `VINYLDNS_MCP_HTTP_ALLOWED_ORIGINS`, empty by default, so every request carrying an
  `Origin` header is rejected. Native MCP clients send none, and this blocks browser-driven
  DNS rebinding and CSRF.

**Limits.**
- Request body limit 1 MiB (`with_max_request_body_bytes`, `tower.rs:299-304, 414`; rmcp's
  default is 4 MiB).
- Header read timeout 10 s (hyper).
- At most 256 concurrent connections (semaphore).
- Token bucket of 10 req/s, burst 30, **per principal**, plus 20 req/s **per IP for
  unauthenticated requests**, so a flood of invalid tokens can't make us verify signatures
  without limit.
- JWKS refetch at most once a minute.
- `GET` SSE streams are closed at `min(token exp, 1 h)`.

## 2. Identity

**Spec version.** I rely on MCP authorization as in revision 2025-06-18/2025-11-25 **[mem]**:
- the MCP server is a resource server that serves RFC 9728 metadata;
- a `401` carries `WWW-Authenticate: Bearer resource_metadata="…"`;
- clients send RFC 8707 `resource=<canonical /mcp URL>`;
- the server **must** validate that tokens were issued for it, and **must not** pass tokens
  through upstream;
- `403 insufficient_scope` with a `scope=` hint triggers step-up (2025-11-25) **[mem]**.

I did not check whether 2026-07-28 changed the authorization flow **[mem: I believe it did
not change the resource-server duties]**.

**Validation: JWT access tokens via JWKS**, using `jsonwebtoken` 12 with
`features = ["aws_lc_rs"]`, default features off. That is the same crate and version rmcp
declares (`rmcp Cargo.toml:1003-1006`), and its crypto backend is already ours.
- Licence MIT; MSRV and dependency tree **unverified** (not in `~/.cargo/registry`).
  Check with `cargo deny` and `cargo +1.89 check` before committing to it.
- **[mem]** jsonwebtoken had a 2026 advisory on claim type confusion; check that 12.x is
  clear.
- Fallback with no new crate: compact JWS verification with
  `aws_lc_rs::signature::{RSA_PKCS1_2048_8192_SHA256, ECDSA_P256_SHA256_FIXED, ED25519}`
  (about 250 lines). It is self-written verification code, so it would need a twin review
  and fuzzing.

Checks, all mandatory:
- Algorithm allowlist RS256/PS256/ES256/EdDSA, chosen **by the JWK** (`kty`/`alg`), never
  by the token header. Reject `none` and `HS*`.
- `kid` must resolve in a JWKS fetched over HTTPS from the issuer's RFC 8414 / OIDC
  metadata, or from `VINYLDNS_MCP_OAUTH_JWKS_URL`.
- `iss` must be an exact string match with `VINYLDNS_MCP_OAUTH_ISSUER`.
- `aud` must contain `VINYLDNS_MCP_OAUTH_AUDIENCE`, which defaults to the canonical
  resource URL. Entra uses `api://…` audiences, so this is configurable.
- `exp` is required, `nbf`/`iat` are honoured, with 60 s leeway; `sub` is required.
- Optional `typ=at+jwt` (RFC 9068) with `VINYLDNS_MCP_OAUTH_REQUIRE_AT_JWT=true`. Many
  IdPs don't set it, so `aud` is the main defence against ID tokens being used as access
  tokens.
- **Opaque tokens / RFC 7662 introspection:** phase 2. It reuses reqwest, and is the answer
  for organisations that need immediate revocation.

**Scopes.** Names are configurable; the defaults are `vinyldns:read`, `vinyldns:write`,
`vinyldns:admin` and `vinyldns:enrol`. Read from `scope` (a space-separated string) or
`scp` (string or array). The **effective tool set** is the server ceiling ∩ token scopes:
- the ceiling is `ENABLE_WRITES`, `ENABLE_ADMIN` and `TOOLS` through `select_tools`
  (`server.rs:96`);
- `write` needs `read`, and `admin` needs `write`.

The `#[tool_handler]` (`server.rs:1714`) is replaced by a hand-written
`list_tools`/`call_tool` that filters the router by the request's principal. Every call is
rechecked, not just the list, because the token (and its scopes) can change mid-session.
An out-of-scope call returns `403 insufficient_scope`. The MCP policy file (§4) and
VinylDNS ACLs still apply on top.

**Expiry mid-session.** Every HTTP request carries the token and is validated again.
- An expired token gets `401 error="invalid_token"`. The client refreshes, and the session
  continues if `(iss, sub)` is unchanged.
- An in-flight `wait_for_change` may finish, but `confirm_change` always validates fresh.
- No refresh tokens ever reach the server (the RS never sees them).

**Identity → VinylDNS user.** The principal is `(iss, sub)`; `sub` is stable, unlike email
addresses or UPNs. `VINYLDNS_MCP_OAUTH_USERNAME_CLAIM` (e.g. `preferred_username`) is
used **only** for display and audit, and for an advisory check at enrolment: does
`GET /users/{username}` return the user? VinylDNS's portal maps OIDC users to VinylDNS
users by a configurable claim too (`OidcAuthenticator.scala:60-64`), so operators can point
both at the same IdP claim.

## 3. VinylDNS credentials

### 3.1 What VinylDNS 0.20.2 allows (verified in source)

- **API auth is AWS SigV4-style HMAC only.** The API looks up the user by access key,
  decrypts the stored secret, checks the signature and refuses locked accounts
  (`VinylDNSAuthentication.scala:134-160`). There is no bearer, OIDC or
  `on-behalf-of` path. Searching for "impersonat", "onBehalf" and "X-User" in the API
  sources finds nothing.
- **There is no API for creating or regenerating keys.** The only user routes are
  `users/{id}/lock`, `users/{id}/unlock` and `users/{id}` (`MembershipRouting.scala:197-220`).
  Keys are created when the **portal** first logs a user in (`VinylDNS.scala:367-382`) and
  regenerated only through the portal session (`POST /regenerate-creds`, `routes:25`;
  `VinylDNS.scala:342-365`; `User.scala:51-52`).
- **OIDC login gives a portal session, not API credentials.** The user can download them
  afterwards as a CSV (`/download-creds-file`, `VinylDNS.scala:321-340`).
- **The portal "acts as" users by reading their encrypted secret from the shared database
  and decrypting it with the VinylDNS crypto key** (`VinylDNS.scala:733-737`).
- **Super and support users** (`AuthPrincipal.scala:23-27`) bypass zone access checks
  (`AccessValidations.scala:37, 45, 141`), but they act **as themselves**: there is no
  "act as".
- **There is no whoami endpoint** (I checked every `path(...)` in `api/route/*.scala`;
  `GET /users/{id}` takes any ID or name, `MembershipService.scala:359-370`). So the server can prove that a key pair
  works, but not which user owns it.

### 3.2 Options

| Option | How | Verdict |
|---|---|---|
| **A. Self-enrolment vault (chosen)** | The user hands their own keys to the server once; AEAD at rest | Per-user authorization and audit kept; blast radius = enrolled users |
| B. Service account (super/support) | One key pair, the server enforces authorization itself | **Rejected.** It throws away VinylDNS ACLs, owner groups, manual review and attribution (the audit log shows the bot), so it breaks SECURITY.md layer 1 |
| C. Portal-style broker | Read the VinylDNS user table and decrypt with VinylDNS's crypto key | **Rejected.** A compromise exposes **every** VinylDNS user, super users included. It also needs MySQL and the VinylDNS master key |
| D. Keys in client headers (Design A) | The client sends both keys on every request | Simple, no store. But the secret is on the wire and in every laptop's MCP config, and it lives in server memory anyway during use |

### 3.3 The vault

**Record.** `{iss, sub, username?, access_key, key_id, nonce(96-bit random), ct, created,
verified_at, last_used}`.
- `ct` = AES-256-GCM(secret_key) through `aws_lc_rs::aead`.
- **AAD** = `"vinyldns-mcp/v1\0" ‖ iss ‖ "\0" ‖ sub ‖ "\0" ‖ access_key ‖ "\0" ‖ key_id`. A
  ciphertext copied into another user's record (or given another access key) fails to
  decrypt.

**Storage.** A JSON file at `VINYLDNS_MCP_KEYSTORE_PATH`, mode 0600, written atomically
(temp file, fsync, rename), with an in-process `RwLock`. Single instance only in v0.3.0.
The server refuses to start if the file or its directory is group- or world-writable.

**Master key (KEK).**
- `VINYLDNS_MCP_KEYSTORE_KEY_FILE` holds 32 random bytes (base64). It is never an env value
  and never stored next to the vault; the intended source is a systemd credential, k8s
  secret or tmpfs.
- Rotation: `VINYLDNS_MCP_KEYSTORE_KEY_FILES=new,old…` adds old keys for decryption only;
  `vinyldns-mcp keystore rekey` re-encrypts every record under the new key.
- Phase 3: envelope encryption with Vault Transit or a cloud KMS, so the KEK never enters
  the process.

**Enrolment (v0.3.0).**
1. **Self-service.** `PUT /enrolment` with a bearer token carrying scope `vinyldns:enrol`
   and the body `{access_key, secret_key}`. The server:
   1. checks the keys with a signed `GET /zones?maxItems=1` (a `401` is rejected);
   2. optionally runs the advisory username check;
   3. encrypts and stores the record, replacing any earlier record for that principal;
   4. writes an audit event.

   `GET` returns status only (access key and dates, never the secret); `DELETE` revokes.
   The token is a header, not a cookie, so CSRF doesn't apply. Origin is enforced.
   A `vinyldns-mcp enrol --server URL` subcommand reads the token from `--token-file` or
   stdin and the secret from a no-echo prompt (never argv) and calls `PUT`.
2. **Operator.** `vinyldns-mcp keystore add --issuer … --subject …` on the host, reading
   keys from stdin. Covers small teams and a single user on a remote host.
3. **Phase 2:** a browser page at `/enrol` (static HTML, in-page PKCE as a public client,
   strict CSP), so users never handle raw tokens. Possibly URL-mode elicitation instead
   **[mem: 2025-11-25 added it for exactly this]**.

**Secrets never go through the conversation.** If the caller isn't enrolled, the tool
result says "not enrolled: enrol at `<VINYLDNS_MCP_ENROL_URL>`". The URL comes from server
configuration, so the model can't change it. There is no MCP tool that accepts keys.

**Why enrolling someone else's keys doesn't matter much.** Because there is no whoami, a
user could enrol another person's key pair. But they already hold that key pair and could
use it directly, so the server grants nothing new. Overwriting someone else's record needs
*their* token. The audit log records the principal and the access key.

**Rotation.**
- Users rotate in the portal and enrol again.
- A stored key that VinylDNS rejects with `401` marks the record `stale`. Calls then fail
  with a "re-enrol" hint; the current hint in `client.rs:31-36` names env vars, so the
  wording changes in HTTP mode.
- `keystore list` shows `verified_at`/`last_used`, so the operator can expire records
  unused for a configurable period (default 90 days).

**Revocation and offboarding.**
1. The IdP disables the user, and new tokens stop at once; existing tokens die at `exp`
   (recommend ≤10 min access-token lifetime).
2. `keystore remove`, or `DELETE /enrolment`.
3. VinylDNS `PUT /users/{id}/lock` (super user) or regenerating the key kills the key
   everywhere.

**In memory.**
- One shared `reqwest::Client`. A per-principal `Signer` is cached for 5 minutes or less,
  and the cache entry is dropped when the vault record changes.
- `Signer.secret_key` (`signer.rs:46-51`, now a plain `String`) becomes
  `Zeroizing<String>`; `zeroize` is already transitive.
- `VinylDnsClient` is split into transport (`http`, `base`) and signer, so building a client
  per principal is cheap (`client.rs:56-79`).

### 3.4 Blast radius (honest comparison)

| Compromise | Design B (vault) | Design A (header keys) |
|---|---|---|
| Vault file only | Nothing usable without the KEK | n/a |
| Vault and KEK, or full process/host | **All enrolled users' keys**, until they rotate | Keys of users active during the compromise; with a persistent implant, the same over time |
| A client laptop or MCP config | One short-lived token (≤10 min, one audience) | **Permanent key pair**, valid until the user rotates it in the portal |
| Network / TLS-terminating proxy logs | Tokens (short-lived) | **Secret keys** in headers, possibly logged by proxies |

B concentrates risk in one hardened host and removes it from every client. A spreads
long-lived secrets onto every client and onto the wire. Total compromise of B is worse than
a short compromise of A, which is the strongest argument against B. It is mitigated by:
- the KEK file kept out of the store and out of the env;
- least-privilege VinylDNS users (SECURITY.md);
- stale-record expiry;
- the phase 3 KMS, where a host compromise allows live use but not bulk export of keys.

## 4. Isolation

**Principal.** `Principal { owner: [u8; 32] = sha256(iss ‖ 0 ‖ sub), iss, sub, username,
scopes, exp, client_id (azp/client_id), jti }`. The auth layer inserts it into
`http::request::Parts.extensions`, and rmcp passes `Parts` to handlers through
`RequestContext.extensions` (`tower.rs:1454-1510`).

**Client.** `VinylDnsServer` gets a `CredentialSource`:
- `Fixed(VinylDnsClient)` for stdio, which is today's behaviour;
- `PerPrincipal(Arc<Broker>)` for HTTP.

The 52 `self.client` uses (server.rs 29, admin.rs 15, wait.rs 5, dns_check.rs 2,
lookup.rs 1) become `self.client(&ctx)?`, which adds `ctx: RequestContext<RoleServer>` to
the tools that lack it. The change is mechanical, and the compiler enforces it.

**Pending plans** (`pending.rs`):
- `PendingChange` gains `owner` and `session: Option<String>`.
- `peek`, `take`, `discard` and `list` take the owner. A mismatch returns `NotFound` (not
  "forbidden"), so no existence oracle.
- When a session ID exists, the plan is also bound to it, so a plan made in one
  conversation can't be confirmed from another. In stateless 2026-07-28 mode it is bound to
  the owner only.
- `apply` runs with the **planner's** credentials, which is the same principal by
  construction.
- `MAX_PENDING = 100` (`pending.rs:18`) becomes 20 per owner and 1000 globally, so one user
  can't exhaust everyone's plan slots.
- Tokens stay UUIDv4 and single-use.

**Caches.** `ZoneCache` is already per call (`server.rs:638`). The client cache is keyed by
owner. Nothing is cached across principals.

**Policy and tools.**
- One policy file and one tool ceiling for the whole server in v0.3.0; scopes narrow them
  per user.
- Phase 2: per-group policy (`[[policy.group]] claim="groups" value="dns-team"`).

**DNS check SSRF.** `check_delegations` takes arbitrary `nameserver_addresses` and `ip:port`
values (`dns_check.rs:89, 396`; `dns.rs:535-556`). On a shared host that lets any user make
the server send UDP/TCP packets to internal addresses and ports. In HTTP mode, custom
nameservers are disabled unless `VINYLDNS_MCP_DNS_ALLOW_CUSTOM_NAMESERVERS=true`, and
port 53 is required.

## 5. Confirmation over HTTP (task 53)

- **Protocol before 2026-07-28 (stateful sessions):** `elicit` works. rmcp sends the
  elicitation on the POST's SSE stream, and the existing logic (`server.rs:1351-1407`,
  `588-591`) is unchanged. `auto` and `token` behave as today.
- **Protocol 2026-07-28 (stateless):** server requests are refused, so `elicit` refuses and
  `auto` falls back to the client's tool approval, exactly as on stdio today. The owner
  binding still means a token leaked into another user's conversation is useless.
- **Recommended for shared deployments:** `VINYLDNS_MCP_CONFIRMATION=elicit`, documenting
  that clients on 2026-07-28 can only read until task 53 is done.
- **Task 53** (`InputRequiredResult`, `model/mrtr.rs`; HMAC `requestState`, the
  `request-state` feature in `model/request_state.rs`) fits HTTP naturally. The
  `requestState` must include `owner`, the plan token and `exp` under its HMAC, so a
  replayed or cross-user state is rejected. I'd do it in v0.3.x, right after this work.
- **Phase 3, OAuth-only:** out-of-band web approval (`CONFIRMATION=web`). `confirm_change`
  returns `approve at <server>/approve/<id>`; the user signs in to the IdP in a browser
  (with step-up MFA if wanted) and sees the preview there. This works on every protocol
  version, and neither the model nor a compromised client can answer it. Design A cannot
  offer it, because it has no user identity.

## 6. Configuration and operations

New variables (stdio ignores all of them and stays the default):

- `VINYLDNS_MCP_TRANSPORT=stdio|http` (default `stdio`), or the `--http` flag.
- `VINYLDNS_MCP_HTTP_BIND`, `_ALLOWED_HOSTS`, `_ALLOWED_ORIGINS`, `_TLS_CERT`, `_TLS_KEY`,
  `_TLS=proxy`, `_PUBLIC_URL` (the canonical resource URL), `_MAX_BODY_BYTES`,
  `_RATE_LIMIT`.
- `VINYLDNS_MCP_HTTP_AUTH=oauth|none`. `none` is allowed **only** on a loopback bind with
  the env keys: single-user HTTP for clients that can't speak stdio.
- `VINYLDNS_MCP_OAUTH_ISSUER` (required), `_AUDIENCE`, `_JWKS_URL`, `_SCOPES_READ/_WRITE/_ADMIN/_ENROL`,
  `_USERNAME_CLAIM`, `_REQUIRE_AT_JWT`, `_LEEWAY_SECS`, `_AUTHORIZATION_SERVERS` (for the
  metadata document).
- `VINYLDNS_MCP_KEYSTORE_PATH`, `_KEY_FILE(S)`, `_MAX_IDLE_DAYS`; `VINYLDNS_MCP_ENROL_URL`.
- In HTTP OAuth mode, `VINYLDNS_ACCESS_KEY`/`_SECRET_KEY` must be **unset**. The server
  refuses to start otherwise, so a shared server can't silently use one person's keys.

**Logs and audit.**
- Normal logs go to stderr.
- An audit stream (`target = "audit"`, JSON lines) records: `auth_fail{reason, ip}`,
  `tool_call{owner, user, client_id, session_hash, tool}`,
  `plan_created/confirmed/applied/declined{owner, token_hash, kind, summary}`,
  `enrol/revoke/stale`.
- It never contains tokens, keys or full previews. Tokens are logged as `jti` or a SHA-256
  prefix.
- Log injection is avoided by structured fields only.

**Health and shutdown.**
- `/healthz` reports liveness.
- `/readyz` returns `200` once the JWKS is fetched and the vault is loaded, `503` otherwise.
- `SIGTERM`/`SIGINT` → `cancellation_token.cancel()` (`tower.rs:240-244`), stop accepting
  connections, drain for 10 s. Pending plans are in memory and are lost on shutdown, as now
  (documented).

## 7. Testing

**Unit tests:**
- JWT: every check, including `alg=none`, HS256 using the RSA public key as HMAC secret,
  unknown `kid`, wrong `iss`/`aud`, an ID token (aud = client_id), expired/nbf, missing
  `sub`, `scp` vs `scope`.
- Scope → tool filtering.
- Vault: AEAD round-trip, AAD swap fails, wrong KEK, rekey, permission checks, atomic
  write.
- Pending store: owner and session binding, quotas.
- Session binding.
- Rate limiter.
- Config: refusals such as public bind without TLS, `auth=none` on a public bind, and env
  keys set in OAuth mode.

**End-to-end tests** (`tests/e2e_http.rs`):
- The server runs in-process on `127.0.0.1:0`.
- A **fake issuer**: a test ES256 key from `aws-lc-rs`, with its JWKS and metadata served by
  `wiremock`; it signs tokens per test.
- rmcp's client with `transport-streamable-http-client-reqwest` as a **dev-only** feature
  (rmcp uses reqwest 0.13 like us, so no second copy).
- VinylDNS is wiremocked, as in `tests/common`.
- Flows: 401 with the `WWW-Authenticate` metadata pointer; metadata JSON; enrol → read →
  plan → confirm; scope step-up 403.
- **Negative tests:**
  - user B can't confirm, list or discard user A's plan;
  - B's token on A's session ID → 403;
  - a write tool with read scope;
  - an expired token mid-session, then a refreshed token on the same session;
  - Host and Origin rejection;
  - an oversized body → 413;
  - an unenrolled user gets the enrol hint;
  - a stale key → re-enrol hint;
  - custom nameservers refused.

**Live smoke test** (`scripts/smoke_test_http.py`):
- Against the quickstart, with a tiny local issuer (Python `cryptography` signs the JWTs;
  `vinyldns_sig_reference.py` already exists).
- Two quickstart users enrol; check that each sees only their own zones and that
  cross-user confirmation fails.
- Added to the CI job.

**Existing tests:** all stdio e2e tests run unchanged. That is the regression guarantee.

## 8. Docs, versioning and phases

**Docs.**
- New `docs/HTTP.md`: deployment, IdP setup (resource, audience, scopes, DCR/CIMD
  caveats), proxy, enrolment.
- Update `SECURITY.md` (new trust model and threat table), `CONFIGURATION.md`, README,
  CHANGELOG, TASKS, PROJECT_STATUS.

**Versioning.** Purely additive, so it fits a **minor** release (v0.3.0). Stdio defaults
and behaviour don't change. The library's `VinylDnsServer::new` signature does change; it
is pub in a 0.x crate, so that is allowed under SemVer for 0.x minors, but CHANGELOG it.

**Phases.**
- **v0.3.0 (this task):** HTTP transport, JWT/JWKS resource server, metadata document,
  scopes, vault with KEK file, `PUT /enrolment` plus the CLI and operator enrolment,
  principal-bound plans and sessions, limits, audit log, tests, docs.
- **v0.3.x:** task 53 with principal-bound `requestState`; RFC 7662 introspection.
- **v0.4.0:** browser enrolment page or URL elicitation; per-group policy; KMS/Vault
  envelope encryption; shared vault for HA (multiple instances; also needs a shared
  pending store or the stateless `requestState` from task 53); web approval
  (`CONFIRMATION=web`).

If v0.3.0 has to be smaller, ship `HTTP_AUTH=none` (loopback, env keys) first. It is
about 600 lines and useful for HTTP-only clients, and the OAuth core can follow in v0.3.1.

## 9. Threats

**Defended:**

| Threat | Defence |
|---|---|
| Token theft from client or network | Short-lived, audience-bound tokens; TLS required |
| Token from another resource replayed here (confused deputy) | `aud`/`iss` check; no passthrough (VinylDNS doesn't take bearer tokens anyway) |
| `alg` confusion, forged JWKS | JWK-pinned algorithm; HTTPS JWKS from the configured issuer only |
| Session hijack | Session ↔ principal binding |
| Cross-user plan confirmation or discovery | Owner-bound store, `NotFound` on mismatch |
| Pending-slot exhaustion | Per-owner quota |
| DNS rebinding, CSRF | Host allowlist, Origin enforcement, header-only bearer |
| Request flooding, slow loris, large bodies | Limits in §1 |
| SSRF through the DNS tools | Custom nameservers off in HTTP mode |
| Ciphertext swap in the vault | AAD |
| Secrets in logs or conversation | Redaction; audit hashes; no key-accepting tool |
| A shared server running on one person's keys | Refuse to start when env keys are set in OAuth mode |
| Privilege drift | VinylDNS ACLs, policy file and scope ceiling all apply |

**Residual risks:**
1. **Host/process compromise exposes every enrolled key pair.** This is the biggest
   weakness versus Design A; reduced by the KMS in phase 3, not removed.
2. JWTs can't be revoked before `exp` until introspection exists.
3. The model can still persuade a human to approve, and a compromised client can answer
   its own dialogs (as today).
4. 2026-07-28 clients have no server-side confirmation until task 53.
5. Enrolment can't prove which VinylDNS user owns a key (no whoami); this is harmless as
   argued, but attribution relies on the audit log.
6. **IdP compatibility.** MCP clients need DCR or Client ID Metadata Documents, or a
   pre-registered client ID, and RFC 8707 support **[mem: Entra ID lacks DCR and maps
   `resource` to its own audiences]**. This is an adoption cost Design A doesn't have.
7. Pending plans are lost on restart.
8. Supply chain: about three new direct crates.

## 10. Implementation plan

Sizes are lines of Rust including unit tests.

1. **Split the client** (`client.rs`, `signer.rs`): separate transport and signer;
   `Zeroizing` secret. About 80 lines.
2. **`CredentialSource` and `ctx` on every tool** (`server.rs`, `server/{admin,wait,dns_check,lookup}.rs`).
   About 250 lines, mechanical; stdio tests must stay green.
3. **Owner/session-bound `PendingStore` and quotas** (`pending.rs`). About 120 lines.
4. **Config** (`config.rs`): new variables and the refusal rules. About 300 lines.
5. **Vault** (new `src/keystore.rs`): AEAD, file I/O, rekey. About 350 lines.
6. **Auth** (new `src/http/auth.rs`): JWT, JWKS cache, scopes, `WWW-Authenticate`, the
   metadata document. About 450 lines.
7. **HTTP server** (new `src/http/{mod,limits}.rs`): hyper listener, TLS, router, session
   binding, rate limits, shutdown, enrolment endpoints. About 500 lines.
8. **Scope-filtered `list_tools`/`call_tool`** (`server.rs`, replacing `#[tool_handler]`)
   and the DNS SSRF switch. About 150 lines.
9. **`main.rs`**: transport selection and the `enrol` and `keystore add|list|remove|rekey`
   subcommands. About 200 lines.
10. **Tests**: `tests/e2e_http.rs` and `tests/common/issuer.rs` (about 800 lines), plus
    `scripts/smoke_test_http.py` (about 300 lines).
11. **Docs** as in §8.

Total: about 3.2k lines of Rust and 300 of Python, in roughly 3 PRs (1–3 refactor; 4–8
server; 9–11 CLI, tests, docs), each twin-reviewed.

**Cargo.toml changes:**
- rmcp: add `transport-streamable-http-server`; in dev, add
  `transport-streamable-http-client-reqwest`.
- `hyper` (`server`, `http1`) and `hyper-util` (`server`, `service`, `tokio`): already
  locked.
- `tower`: already locked.
- `tokio-rustls`: already locked.
- `tokio`: add the `signal` feature.
- `aws-lc-rs` as a direct dependency: already locked; licence `ISC AND (Apache-2.0 OR ISC)`.
- `zeroize`: already locked.
- `base64` 0.22: already locked.
- **New: `jsonwebtoken` 12.** MIT; MSRV and tree to be verified, with the fallback in §2.
