# Task 22, round 2: red-team attack on designs A and B

Judged against `threat-model.md` (criteria 1-23, attacks A1-A19). Claims were checked against the code:
vinyldns-mcp main, rmcp-3.16.0 (`~/.cargo/registry/.../rmcp-3.16.0`) and VinylDNS 0.20.2 (the VinylDNS source tree).
Read-only; nothing was changed.

## 0. Design claims I verified (or refuted)

| Claim | Result | Evidence |
|---|---|---|
| A §4: dropping 2026-07-28 from `supported_protocol_versions` also binds the stateless path | **True.** Per-request versions are rejected if not listed, and `initialize` negotiation is bounded by the list. | rmcp `handler/server.rs:126-136`, `:470-488`; `tower.rs:497-504` |
| A/B: rmcp passes `http::request::Parts` (all headers) into `RequestContext.extensions` | **True.** So in B the `Authorization: Bearer` value is visible to every handler unless stripped. A strips its headers; B does not say it will. | `tower.rs:1457-1510` |
| rmcp logs whole messages, not headers | **True.** Messages at `trace` only (`tower.rs:1700, 1736, 2576`); headers only in warn lines for Host/Origin rejects (`:1321, :1410`). | |
| A: VinylDNS keys are identifiers/secrets of a fixed shape | Access key and secret are **both 20 random alphanumerics**, indistinguishable by format. | `vinyldns/modules/core/.../User.scala:52, :76` |
| B: "custom nameservers off" closes DNS SSRF | **False.** `check_delegations` also queries addresses taken from **user-writable VinylDNS glue records** and from the system resolver, on port 53. | `src/server/delegation.rs:208-226`, `:373-395` |
| B: "jsonwebtoken had a 2026 advisory [mem]" | **Not found.** The local advisory-db has a `jwt` crate dir, none for `jsonwebtoken`. Unverified either way. | `~/.cargo/advisory-dbs/*/crates/` |
| Both: rmcp has no session cap | **Confirmed** (none in `session/local.rs`). Both designs add caps. | |
| Both: VinylDNS has no whoami, impersonation or key-issuing API | Consistent with my F15 and with B §3.1. | `VinylDNSAuthentication.scala:134-165` |

---

## 1. Design A: per-client keys in `X-VinylDNS-*` headers

### 1.1 Criteria

| # | Criterion | A | Reason |
|---|---|---|---|
| 1 | stdio default, loopback bind | Met | §1 Bind, §5 |
| 2 | non-loopback requires TLS | Met | Even stricter: in-process TLS, no proxy override. |
| 3 | Host allowlist, never disabled | Met | §1 |
| 4 | `enforce_origin_validation` | Met | §1 |
| 5 | body ≤1 MiB, header timeout, session caps | Met | 1 MiB, 10 s, 100 total / 10 per principal, 64 in flight |
| 6 | https API URL, no redirects | **Not met** | Not mentioned. `client.rs` keeps reqwest's default redirect policy, and `main.rs` only warns on http. |
| 7 | API URL/policy/tools from config only | Met (implicit) | Nothing comes from headers except keys. |
| 8 | authenticate every request incl. GET/DELETE/resume | Met | Gate step 1 |
| 9 | session ↔ principal binding | Met | Session bound to `fp`; 404 on mismatch |
| 10 | no fallback to server keys | Met | Refuses to start if env keys are set; template client fails closed |
| 11 | principal-scoped plans, uniform NotFound | Met | `Owner{fp, session}` |
| 12 | apply with the creator's credentials | Met | Owner match on `fp` (which covers the secret) means the confirm request's keys are the planner's keys. |
| 13 | per-principal plan quota | Met | 20 per owner, 1000 global |
| 14 | caches per call or per principal | Met | |
| 15 | header charset/length, duplicates, generic error | **Partly** | Checks non-ASCII and ≤256 bytes, not `[A-Za-z0-9]{20}` (A-6). |
| 16 | no credentials or session IDs in logs | **Partly** | Auth failures log the "access key", which can be the secret (A-3). |
| 17 | zeroize; SHOULD disable core dumps | **Partly** | Zeroize yes; core dumps not addressed. |
| 18 | vault at rest | n/a | |
| 19 | SECURITY.md/CONFIGURATION.md updates | Met | §8 |
| 20 | DNS target address policy | **Not met** | DNS tools are not mentioned at all (A-1). |
| 21 | cap nameserver lists | **Not met** | |
| 22 | DNS/wait concurrency per principal | **Partly** | Generic rate and in-flight limits only. 64 in-flight × 300 s `wait_for_change` (`wait.rs:27`) lets one user hold every slot. |
| 23 | refuse `token` mode with writes over HTTP | **Partly** | Good addition: `elicit` drops 2026-07-28. But `token` and `auto` are allowed unchanged. |

### 1.2 Findings

**A-1 (High): DNS SSRF and port-scan oracle left open (A5).** Any authenticated user can call
`check_record_set_dns` with `nameservers=["169.254.169.254:80","10.0.0.5:6379",...]` (`dns_check.rs:132-149`).
The same works with `check_delegations` and `nameserver_addresses` (`:396-401`), or by planting glue records
(`delegation.rs:208-226`). The server then sends UDP, then TCP, DNS-framed packets with an attacker-chosen qname to
those targets (`dns.rs:333-370`). The list has no length cap, so a single 1 MiB body holds tens of thousands of
targets, each resolved through the system resolver. The per-address status that comes back is a port-reachability map
of the server's network.
*Fix:* in HTTP mode, apply an address policy to every target **after resolution**, including glue and discovered NS
addresses. Deny loopback, link-local/metadata, unspecified, multicast and the server's own addresses. Allow private
ranges only through `VINYLDNS_MCP_DNS_ALLOWED_NETS`. Use port 53 unless allowlisted, and cap targets at 10.
Alternatively, adopt B's default (custom targets off) **plus** the policy for glue/NS.

**A-2 (Medium): the per-IP auth-failure limiter is a team-wide DoS behind any proxy.** A ignores
`X-Forwarded-For`, so with a proxy every client has the proxy's IP. Five bad requests in a minute (an attacker, or a
user with a typo) give **every** user 429 for 5 minutes, and the attacker can keep it there.
*Fix:* never apply the failure bucket to requests whose `fp` is already in the validation cache. Key failure buckets
on access key **and** IP. Add an opt-in `TRUSTED_PROXIES` CIDR list to honour `X-Forwarded-For`. Put a global
semaphore on probes (that also bounds A-9).

**A-3 (Medium): a secret is logged when headers are swapped.** §6: "Auth failures log … the access key only if it is
≤ 64 printable chars". Both VinylDNS keys are 20 alphanumerics (`User.scala:76`). A user who puts the secret in the
access-key header (an easy mistake, since nothing tells them apart) gets the secret written to the audit log. A
malicious client can also fill the log with junk values.
*Fix:* on failure, log only `HMAC(process_key, access)[..8]` and the IP. On success, the access key is fine to log,
because VinylDNS confirmed it.

**A-4 (Medium, shared with B): API transport hardening is missing (criterion 6).** A shared server multiplies the
value of signed requests, which VinylDNS lets anyone replay forever (`Aws4Authenticator.scala:110-133`, no freshness
check). In HTTP mode, plain `http://` to a remote VinylDNS must be a startup error, not the current warning
(`main.rs`, `config.rs:238`). The VinylDNS client must also not follow redirects (`client.rs:63-66`; whether reqwest
strips `Authorization` cross-host is UNVERIFIED).
*Fix:* both changes, plus tests T-10/T-11.

**A-5 (Medium, shared with B): `token` mode is allowed on a shared server (A14).** In `token` mode, any prompt-injected
agent on the team server applies changes with no human. On a team server, injected content can come from another user
(a TXT record, a change comment).
*Fix:* in HTTP mode, `token` + writes is a startup error unless `VINYLDNS_MCP_HTTP_ALLOW_TOKEN_CONFIRMATION=unsafe`
is set. Log a warning at startup when `auto` can fall back to tool approval.

**A-6 (Low): header validation is too loose.** Only "non-ASCII, ≤256 bytes" is checked. hyper/http already reject
CR/LF and other control characters. But `/`, `,` and `=` reach `Credential={access}/{scope}` (`signer.rs:96`), which
VinylDNS parses with a regex, so the access key goes into the signature and the logs unchecked.
*Fix:* require `^[A-Za-z0-9]{16,64}$` for both headers, and send a 401 before any probe.

**A-7 (Low): `wait_for_change` and DNS checks can monopolise the global 64 in-flight slots.** One user (10 sessions,
rate 20/s) can start 64 waits of 300 s each.
*Fix:* a per-principal in-flight cap (e.g. 8) and a separate semaphore for DNS checks and waits.

**A-8 (Low): a GET SSE stream outlives key revocation.** The gate checks keys once, when the stream opens. With
`sse_keep_alive` the stream can stay open for hours after the key is regenerated. It only carries that session's own
messages, so the impact is low.
*Fix:* close standalone streams after `AUTH_CACHE_SECS × N`, or when a VinylDNS 401 evicts the `fp`.

**A-9 (Low): probe amplification.** Every distinct invalid key pair costs one signed VinylDNS request (only
single-flighted per `fp`). Many IPs can push load onto VinylDNS.
*Fix:* the global probe semaphore from A-2. Reject bad formats (A-6) before probing.

**A-10 (Info, accepted): the secret crosses the network on every request.** Exposure goes from "never" to "this
process, over TLS". Because TLS is in-process and there is no override, only this process sees it, which is the
exposure B also has (B decrypts the same secret into memory). The client configs hold the same keys they hold today.
I accept A's residual list (§9), provided SECURITY.md says it plainly.

**A-11 (Info): design gaps to close before implementation.**
- Which clients send custom headers on GET and DELETE is unverified. If one doesn't, SSE breaks, and A must fail
  loudly rather than fall back.
- The session registry must be written before the initialize response leaves the middleware, or a race exists.
- `close_session` must delete the registry entry **and** purge plans, or a later request with the same ID could hit
  stale state. Session IDs are UUIDv4 (`common/server_side_http.rs:18-20`), so reuse is practically impossible, but
  the code should not rely on that.

---

## 2. Design B: OAuth 2.1 resource server + AES-GCM vault

### 2.1 Criteria

| # | Criterion | B | Reason |
|---|---|---|---|
| 1 | stdio default, loopback | Met | But see B-1 for `HTTP_AUTH=none`. |
| 2 | non-loopback requires TLS | Met | `TLS=proxy` is an explicit flag (allowed by my criterion). |
| 3 | Host allowlist | Met | |
| 4 | Origin enforcement | Met | |
| 5 | limits | Met | 1 MiB, 10 s, 256 connections, 8/1000 sessions, per-IP unauthenticated bucket |
| 6 | https API URL, no redirects | **Not met** | Not mentioned (shared with A-4). The JWKS/metadata fetch also needs this (B-5). |
| 7 | config-only URLs | Met | Enrol URL comes from config: good. |
| 8 | authenticate every request | Met | Every POST/GET/DELETE validated; SSE closed at `min(exp, 1 h)`. |
| 9 | session ↔ principal | Met | 403 on mismatch |
| 10 | no fallback | **Partly** | Met in OAuth mode. `HTTP_AUTH=none` *is* a server-key mode with no authentication (B-1). |
| 11 | principal-scoped plans | Met | Owner and session binding |
| 12 | apply with the creator's credentials | **Partly** | Same principal, but not the same key: re-enrolment between plan and confirm swaps the VinylDNS user (B-6). |
| 13 | per-principal quota | Met | |
| 14 | caches | Met | |
| 15 | iss/aud/exp/alg, no passthrough, (iss,sub), RFC 9728 | **Partly** | Solid core. Missing: a client allowlist (B-3), ID-token resistance in the default config (B-4), an issuer-metadata mix-up check (B-5), and multi-`aud` handling (B-10). |
| 16 | no tokens in logs | **Partly** | The audit stream is good, but `Authorization` stays in `Parts` (B-7). |
| 17 | zeroize/core dumps | **Partly** | Zeroize yes; core dumps not addressed. That matters more in B: a dump holds the KEK and every cached signer. |
| 18 | vault encrypted, permissions, rotation | **Partly** | AEAD with AAD and KEK rotation are good. The permission check covers writability only, not readability (B-8). |
| 19 | docs | Met | |
| 20 | DNS address policy | **Partly** | Custom targets are off by default, but the glue/NS paths remain, and the opt-in has no address policy (B-2). |
| 21 | cap lists | **Partly** | Moot while custom targets are off; not stated for the opt-in. |
| 22 | DNS/wait concurrency | **Partly** | Rate buckets only. |
| 23 | `token` mode refusal | **Not met** | Recommends `elicit`; doesn't refuse `token`. |

### 2.2 Findings

**B-1 (High): `HTTP_AUTH=none` is an unauthenticated server holding env keys.** "Allowed only on a loopback bind with
the env keys" (§6). On loopback, anything on the host can reach it: every other Unix user on a jump box, every
container sharing the network namespace, a `kubectl port-forward`, an `ssh -L`, or any local process. They all get the
owner's VinylDNS rights, including writes if enabled. Host and Origin checks stop browsers, not local processes. This
is exactly the "localhost is not an authentication boundary" failure from RUSTSEC-2026-0189. Design A has no such mode.
*Fix:* drop `none`. Or require a random bearer token generated at startup and written to a 0600 file (or listen on a
0600 Unix socket), and refuse writes in that mode.

**B-2 (Medium): DNS SSRF only partly closed.** With custom nameservers off, `check_delegations` still probes:
- the addresses the system resolver returns for NS host names (attacker-controlled through public DNS);
- glue A/AAAA records any zone writer can create in VinylDNS, e.g. `ns1.sub.zone. A 169.254.169.254`
  (`delegation.rs:213-226`, `:382-395`).

Both go to port 53, so the impact is limited to port-53 probing and reachability mapping of internal ranges. The
opt-in flag reopens arbitrary addresses on port 53 with no address policy.
*Fix:* the same post-resolution address policy as A-1, applied to every DNS target in HTTP mode.

**B-3 (Medium): any OAuth client can get tokens for this resource, and enrolment is reachable from any of them.**
B validates `aud`, but does not restrict `azp`/`client_id`. If the IdP allows dynamic registration (B needs it for
MCP clients), an attacker registers a client and phishes the user's consent. The resulting token works here (consent
phishing). Scope `vinyldns:enrol` can be requested by the same MCP client, so a compromised client can also
`DELETE`/`PUT /enrolment`: it can swap the user's vault record for keys the attacker owns, so the user's later
changes are signed as the attacker's VinylDNS user (attribution confusion), or simply lock the user out.
*Fix:*
- `VINYLDNS_MCP_OAUTH_ALLOWED_CLIENTS` (an `azp`/`client_id` allowlist), required when DCR is on.
- Accept `vinyldns:enrol` only from a configured enrolment client, and require `auth_time` within 5 minutes
  (step-up) for `PUT` and `DELETE /enrolment`.

**B-4 (Medium): ID tokens accepted under a common misconfiguration.** `REQUIRE_AT_JWT` defaults to false. Operators
on Okta/Entra often set the audience to the client ID, and the IdP's **ID tokens** carry `aud = client_id`. Those ID
tokens (which leak to browsers, logs and front-ends) then validate as access tokens.
*Fix:*
- Reject any token that has a `nonce` claim or lacks `scope`/`scp`.
- Refuse to start if `AUDIENCE` equals an entry in `ALLOWED_CLIENTS`.
- Make `REQUIRE_AT_JWT=true` the default, with an opt-out for IdPs that don't set it.

**B-5 (Low-Medium): JWKS/metadata fetch behaviour is unspecified.**
- **Mix-up:** RFC 8414 §3.3 requires the metadata `issuer` to equal the configured issuer.
- **Downgrade/SSRF:** the fetch must use https only and follow no redirects. The 0457 lesson applies only if the URL
  is ever derived from token contents, which it must never be: no `jku`/`x5u` header use. State it.
- **Availability:**
  - An unknown `kid` triggers a refetch at most once a minute, so random `kid`s keep the server refetching every
    minute.
  - A failed refetch must keep the last good JWKS: fail neither open nor closed.
  - A refetch that returns fewer keys must not drop a key in use before its tokens expire. This is acceptable, but
    write it down.

**B-6 (Low-Medium): a plan isn't bound to the key it was planned with.** The principal re-enrols (or someone holding
their token does, B-3) between plan and confirm. The change is then applied with a **different VinylDNS user** than
the one whose view built the preview and the policy facts.
*Fix:* `PendingChange.owner` = `(owner_hash, vault key_id)`. On a mismatch, return NotFound with a re-plan hint.

**B-7 (Low): the bearer token stays in `Parts`.** rmcp inserts the full `http::request::Parts` into handler extensions
(`tower.rs:1457-1510`, and rmcp's own doc example logs `{parts:?}` at `:1466`). Any future debug line leaks a
10-minute token.
*Fix:* after validation, remove `Authorization` from `Parts` (or mark it `set_sensitive(true)`), and add a log-grep
test as in A.

**B-8 (Low): vault and KEK permissions.** "Refuses to start if the file or its directory is group- or world-writable"
should also refuse **readable** (mode must be ≤0600, directory ≤0700). It should also check that the KEK file is
≤0400, owned by the service user, and not in the vault's directory. Without a core-dump block (criterion 17), a crash
writes the KEK and the cached secrets to disk.
*Fix:* add those checks, plus `prctl(PR_SET_DUMPABLE, 0)` and `RLIMIT_CORE=0` in HTTP mode.

**B-9 (Low): the enrolment endpoint carries secrets and validates keys.**
- `PUT /enrolment` takes `{access_key, secret_key}` in a body. That body must never pass through rmcp, a trace layer
  or the general body logger.
- Its size limit should be about 4 KiB.
- Each call is a signed VinylDNS probe, so it is a key-validity oracle for anyone with enrol scope.

*Fix:* a dedicated handler with a small body limit, a per-principal enrol rate limit (e.g. 5/hour) and an audit
event on every attempt.

**B-10 (Low): multi-audience tokens.** "`aud` must contain AUDIENCE" accepts `aud=[mcp, other-api]`, so `other-api`
can replay its tokens here.
*Fix:* reject multiple audiences unless `azp` is in `ALLOWED_CLIENTS`.

**B-11 (Info): the step-up `403 insufficient_scope` needs the body parsed before rmcp.** A `tools/call` arrives as a
POST. To answer with HTTP 403 and `WWW-Authenticate: …scope=` (the MCP step-up signal), the auth layer must parse the
JSON-RPC body to find the tool name before handing it to rmcp. Otherwise it can only return a tool error, and the
client won't step up. The design should pick one. Parsing twice is fine at 1 MiB, but batch requests must be handled.

**B-12 (Info): size and dependency risk.**
- About 3.2k LOC, much of it new security code: a JWT validator (or a hand-written JWS fallback), an AEAD vault and an
  enrolment API.
- It needs an IdP that supports RFC 8707 and DCR or CIMD, which B itself flags as an adoption cost.
- More attack surface than A for v0.3.0, and the main benefit (no long-lived keys on laptops) arrives only if users
  stop keeping keys locally, which B can't enforce.

---

## 3. Head to head on my attack list

| Attack | A | B |
|---|---|---|
| A1 cross-principal confirm | Defended | Defended (except key swap, B-6) |
| A2/A3 session hijack, SSE replay | Defended | Defended |
| A4 rebinding/CSRF | Defended | Defended over the network; **local bypass via `none`** (B-1) |
| A5 DNS SSRF | **Open** (A-1) | Partly (B-2) |
| A6 API URL/redirects | Open (A-4) | Open |
| A7 key theft | Server memory and wire (TLS); client configs | Server memory **and at rest** (all enrolled users) |
| A9 confused deputy | Defended (no server key) | Defended in OAuth mode; open in `none` |
| A10 token audience | n/a | Mostly; gaps B-3, B-4, B-10 |
| A11 key oracle / brute force | Defended, but the limiter is a DoS (A-2) | Enrolment oracle (B-9) |
| A13 DoS | Mostly (A-7) | Mostly |
| A14 injection → write | Partly (elicit drops 2026-07-28) | Partly |
| A19 compromised proxy | No terminating proxy off loopback | Terminating proxy allowed; sees only short-lived tokens |

## 4. Verdict

**Accept design A for v0.3.0.** It is the smaller, fail-closed design: there is no server credential, nothing secret
at rest, no IdP dependency, and VinylDNS stays the only authority. Its residual risk (the secret seen by this process
over TLS) is one B also carries, while B adds a vault of every enrolled user's keys. B's real advantage, taking
long-lived keys off client machines, is worth having later, and A deliberately keeps `Authorization` free so B's OAuth
can be layered on.

**Minimum changes to A before implementation (all MUST):**
1. **DNS address policy (A-1/B-2).** Applies in HTTP mode to every DNS target after resolution: caller-supplied,
   glue, discovered NS, and `check_forward_reverse` lookups. Take B's default of "caller-supplied targets off" (opt-in
   flag), add `DNS_ALLOWED_NETS` and a cap of 10 targets. Tests: T-7 plus a planted-glue case.
2. **Limiter fix (A-2).** Cached-valid `fp`s bypass the failure bucket. Key buckets on access key and IP. Add a global
   probe semaphore and an optional `TRUSTED_PROXIES`.
3. **Logs (A-3).** Never log a raw header value on auth failure; log an HMAC prefix instead.
4. **API transport (A-4).** In HTTP mode, a remote `http://` API URL is a startup error, and the VinylDNS client gets
   `redirect::Policy::none()`.
5. **Confirmation (A-5).** `token` + writes over HTTP is a startup error unless an explicit unsafe flag is set. Keep
   A's "elicit drops 2026-07-28" (verified to work: `handler/server.rs:126-136`).
6. **Strict header format (A-6).** `^[A-Za-z0-9]{16,64}$`, checked before any probe.
7. **Concurrency.** A per-principal in-flight cap and a semaphore for DNS checks and waits (A-7). A lifetime for
   standalone SSE streams (A-8).
8. **Process hardening.** Core dumps off in HTTP mode.

**Take from B into A (hybrid):**
- B's audit-stream field set.
- B's per-session plan binding wording, which A already matches.
- B's plan to bind task-53 `requestState` to the owner.

**Reject B's `HTTP_AUTH=none`** outright.

**Defer B to v0.4.0 as an optional second mode on `Authorization`**, conditional on fixes B-1 and B-3 to B-9:
- an `azp` allowlist;
- enrol scope only from a dedicated client with recent `auth_time`;
- at+jwt by default, and a `nonce`-claim reject;
- the issuer-metadata check, no redirects, last-good JWKS;
- plans bound to the vault `key_id`;
- vault/KEK read permissions and core dumps off;
- a dedicated, rate-limited enrolment handler.
