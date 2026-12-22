# Task 22 — Streamable HTTP transport: threat model and acceptance criteria

Red-team input for both designs (A: per-client VinylDNS keys in headers; B: OAuth 2.1 → server-held keys).
Written without seeing either design. "UNVERIFIED" marks claims I did not confirm in code.

## 0. Facts from the code that shape everything

| # | Fact | Source |
|---|---|---|
| F1 | Today one process = one user: one `VinylDnsClient` (one signer, one key pair) and one `PendingStore` per `VinylDnsServer`. | `src/server.rs:647-699` (`pending: Arc::new(...)` at :689), `src/client.rs:53-77` |
| F2 | `confirm_change` looks a plan up **by token only**: no owner, no session. `list_pending_changes` returns **every** token. | `src/server.rs:1322-1324`, `:1356`, `:1401`; `src/pending.rs:183-207` |
| F3 | Plans are capped at 100 **globally** (`MAX_PENDING`); on a shared store one user can fill it for everyone. | `src/pending.rs:18`, `:166-168` |
| F4 | On protocol ≥ 2026-07-28 the server can't elicit, so `auto` falls back to the client's tool approval only, and `elicit` refuses. | `src/server.rs:1370-1371`, `docs/SECURITY.md` |
| F5 | DNS tools send UDP, then TCP, to **any** `ip:port` the caller names (`nameservers`, `nameserver_addresses`). The explicit list has **no length cap**, and host names go through the system resolver. | `src/server/dns_check.rs:132-149`, `:396-401`; `src/dns.rs:537-556`, `:333-370` |
| F6 | DNS fan-out per call: up to 1000 record sets (`MAX_ZONE_LIMIT`), concurrency 8, timeout 3 s per query, and up to 200 delegations with a 60 s budget. `wait_for_change` holds a request open for up to 300 s. | `src/server/dns_check.rs:20-25`, `:93-98`; `src/server/wait.rs:26-27` |
| F7 | Caches are per call today (`ZoneCache`, one resolver per call). | `src/server.rs:637-641`, `src/dns.rs:458` |
| F8 | Plain `http` to a remote VinylDNS gets **only a warning**. | `src/main.rs` (`is_insecure_remote` warn), `src/config.rs:238-244` |
| F9 | rmcp session IDs are UUIDv4 (122 random bits). That is fine for entropy, but rmcp **does not bind a session to any identity**: whoever presents `Mcp-Session-Id` is routed to the session. rmcp has no server-side auth ("rmcp does not authenticate requests itself", RUSTSEC-2026-0461). | `rmcp-3.16.0/src/transport/common/server_side_http.rs:18-20` |
| F10 | rmcp defaults: `allowed_hosts` = loopback only (good). `allowed_origins` = empty, which **disables Origin checks**, and a request with no `Origin` always passes. Body limit 4 MiB. Session idle timeout 300 s, init timeout 60 s. **No cap on the number of sessions** (I found none in `session/local.rs`). | `tower.rs:340-353`, `:1397-1405`, `:55`; `session/local.rs:1395-1403` |
| F11 | SSE resumption replays cached events after `Last-Event-ID` to whoever holds the session ID. Completed streams stay cached for 60 s. Replayed events can include tool results, i.e. **plan tokens and record data**. | `session/local.rs:139-149`, `:1395-1403` |
| F12 | The service factory runs **per session**, and **per request** in stateless (2026-07-28) mode. A `PendingStore` created inside the factory either disappears between requests or, if hoisted to a shared `Arc`, becomes cross-user. | `tower.rs:1635-1653`, `:2512-2513` |
| F13 | POST requires `Content-Type: application/json` (forces a CORS preflight for cross-origin browsers). | `tower.rs:2255-2275` |
| F14 | VinylDNS **does not check `X-Amz-Date` freshness**, so a captured signed request is replayable indefinitely. It compares signatures with `String.equals`. The body hash is signed. | `vinyldns/.../route/Aws4Authenticator.scala:110-133`, `:231-232` |
| F15 | VinylDNS keys are long-lived, unscoped (full user power) and decrypted server-side. There is no impersonation or act-as. "Account with accessKey … not found" and "signature could not be validated" give **different messages**, which is an access-key oracle. | `VinylDNSAuthentication.scala:114`, `:146`, `:164` |
| F16 | reqwest follows redirects by default. Whether `Authorization` is stripped on a cross-host redirect in 0.13: **UNVERIFIED**. | `src/client.rs:63-66` (no redirect policy set) |
| F17 | `SECURITY.md` currently promises "the secret key … is never sent over the network". Design A breaks this promise and must change the doc. | `docs/SECURITY.md` "Secrets handling" |

## 1. Assets and trust boundaries

**Assets (by value):**
1. VinylDNS secret keys (long-lived, unscoped, irrevocable short of regeneration; F15). With B, the server holds *many*.
2. Write authority over DNS zones. An outage is immediate, and record contents can redirect traffic or mail.
3. Pending plans and confirmation tokens. Each is a pre-authorised write. In `token` mode the token alone is the authority.
4. OAuth access/refresh tokens (B), and session IDs (both designs; they act as bearer handles, F9).
5. The server's network position: it can reach VinylDNS, internal resolvers, hidden primaries and cloud metadata.
6. Zone/record metadata. Which zones exist is sensitive in shared or split-horizon deployments.
7. Integrity of the audit trail: the VinylDNS user that is recorded must equal the human who approved.

**Boundaries:**
- B1 client ↔ (proxy) ↔ MCP server: new, network-facing.
- B2 MCP server ↔ VinylDNS API: signed. TLS is optional today (F8).
- B3 MCP server ↔ arbitrary DNS servers (F5).
- B4 between sessions and principals inside one process (did not exist before).
- B5 MCP server ↔ IdP/JWKS (B only).
- B6 model ↔ human: untrusted data in tool results reaches the model.

## 2. Attackers

| ID | Attacker | Capability |
|---|---|---|
| T1 | Unauthenticated network attacker | Reaches the listener. Can send arbitrary HTTP, many connections and large bodies. May guess or steal session IDs. |
| T2 | Malicious web page in a user's browser | Cross-origin fetch/forms to `localhost` or the intranet. DNS rebinding. Can't set custom headers without a preflight. |
| T3 | Another legitimate user of the shared server | Valid credentials or tokens, but different VinylDNS rights. Wants other users' plans, data or keys, or the server's keys. |
| T4 | Compromised / prompt-injected AI client | Controls tool calls in the user's own session. Injected via TXT records, change comments, group descriptions, or data planted by T3. |
| T5 | Malicious MCP client (custom code) | Holds legitimate credentials. Speaks raw protocol: bogus Last-Event-ID, header tricks, session reuse. |
| T6 | Compromised reverse proxy / TLS terminator | Sees every header and body in clear. Can rewrite, replay, and spoof `X-Forwarded-*`. |
| T7 | Insider on the server host | Reads logs, `/proc/<pid>/environ`, core dumps, swap, the key store file and config. |

## 3. Attacks, rating and required mitigation

L = likelihood, I = impact (H/M/L), judged for a shared team deployment.

| # | Attack | Who | L/I | Mitigation a design MUST include |
|---|---|---|---|---|
| A1 | **Cross-principal confirm.** T3 calls `list_pending_changes` and sees all tokens (F2), then `confirm_change` applies someone else's plan, with *whichever client the handler holds* (confused deputy) or with the creator's keys (privilege escalation). | T3, T4 | H/H | Store the owning principal in each plan. `peek`/`take`/`discard`/`list` filter by principal. A non-owner gets the **same** "not found" as a missing token. The apply step uses the creator's credentials and requires requester == creator. Use per-principal quotas instead of the global 100 (F3). |
| A2 | **Session hijack/fixation.** A stolen `Mcp-Session-Id` (proxy logs, Referer, replay) is routed by rmcp without identity (F9). If credentials are cached per session, the session ID becomes the key. | T1, T6, T5 | M/H | Authenticate **every** HTTP request, not only `initialize`. Bind session → principal and reject when they differ. Never accept a client-chosen session ID (rmcp generates it; keep `session_store` off or bound). Never log session IDs. |
| A3 | **SSE replay theft.** Anyone holding the session ID replays prior events, including plan tokens and record data (F11). | T1, T3 | M/H | Apply the same per-request principal check on GET/resume. Either disable resumption, or keep the cache short and identity-bound. Tokens alone must not authorise (A1). |
| A4 | **DNS rebinding / CSRF against localhost.** A page rebinds `evil.com` → 127.0.0.1 and drives tools that use env-held keys. This is the classic RUSTSEC-2026-0189 pattern. | T2 | M/H (loopback mode) | Never call `disable_allowed_hosts`. Keep the loopback default and set an explicit host list for remote. Call `enforce_origin_validation` (reject any present `Origin` not in a configured list; F10). Requests must carry credentials in a non-cookie header so browsers can't attach them. |
| A5 | **SSRF via DNS tools.** `nameservers=["169.254.169.254:80"]`, `10.x.x.x:6379`, or a hostname that resolves internally (the RUSTSEC-2026-0457 lesson: check *resolved* addresses). The result reports reachable/unreachable/garbled, so it works as a **port-scan oracle**. The query name is attacker-chosen, giving partial payload control. | T3, T4, T5 | H/M | In HTTP mode, a caller-supplied target must pass an **address policy applied after resolution**. Deny loopback, link-local, metadata, unspecified, multicast and the server's own addresses. Deny RFC 1918/ULA unless an operator allowlist (CIDRs) permits them. Port 53 only unless allowlisted. Cap the list (≤10 targets). Make error text uniform. Alternatively, disable `nameservers`/`nameserver_addresses` overrides over HTTP and use only `VINYLDNS_MCP_DNS_NAMESERVERS`. |
| A6 | **SSRF / credential redirection via the API URL.** A client-supplied URL (tempting in A for multi-tenant) sends signed requests, and signatures that are replayable forever (F14), to the attacker. A redirect from VinylDNS does the same (F16). | T3, T5 | M/H | `VINYLDNS_API_URL` comes **only** from server config. Never accept a URL from a request header. Set `redirect::Policy::none()` on the VinylDNS client. Require `https` for a non-loopback API URL in HTTP mode (startup error, not a warning; F8). |
| A7 | **Key theft in transit, logs, memory or dumps.** In A the secret crosses B1 on every request, so the proxy (T6) and access logs see it. In B the server's key store is a honeypot (T7). Tracing layers or panics may print headers. | T6, T7 | H/H (A), M/H (B) | Non-loopback binds need TLS: either in-process TLS or an explicit `--trust-proxy-tls` flag plus a documented proxy config. Use a redaction-safe header type, and never log `Authorization` or key headers (a test greps the logs). Zeroize secrets when the session ends. Set `PR_SET_DUMPABLE=0` / `RLIMIT_CORE=0` when serving HTTP. In B: encrypt keys at rest, mode 0600, no keys in env for multi-user, and document rotation. |
| A8 | **Replay of signed VinylDNS requests.** VinylDNS has no freshness check (F14), so a captured POST can be re-run, e.g. to recreate a deleted record. | T6, T7 | L-M/H | TLS to VinylDNS (A6). Never log signed headers. Document this as residual risk (it is VinylDNS's flaw) and recommend fronting VinylDNS with TLS. |
| A9 | **Confused deputy with server keys.** In B, if identity maps to one shared service account, every user gets its rights and the audit trail shows the service account. In A, a request without keys falling back to env keys does the same. | T3 | H/H | No fallback: missing or invalid per-user credentials → 401. In B, map `(iss, sub)` → that user's own key pair, and never a shared account, unless the operator opts in explicitly, the opt-in is documented as "all users share these rights", and writes are disabled. Unmapped identity → 403. |
| A10 | **Token passthrough / audience confusion (B).** The server accepts an IdP token minted for another resource, or forwards the client's token onward. | T3, T5 | M/H | Validate `iss`, `aud` (this server's resource URI, RFC 8707), `exp`/`nbf`, signature and an `alg` allowlist (no `none`/HS with a public key). Never forward the token. Fetch JWKS only from the configured issuer, over https, with the RUSTSEC-0457-style resolved-address policy. Publish protected-resource metadata (RFC 9728) and `WWW-Authenticate` on 401. |
| A11 | **Access-key oracle / brute force through the server (A).** VinylDNS's distinct errors (F15) are relayed to the caller, and the server is an unthrottled proxy. | T1 | M/M | Return one generic 401 for any credential failure. Rate-limit auth failures per source and per access key. Validate the access-key charset (`[A-Za-z0-9]`, length bound) before signing. Don't put raw VinylDNS auth errors in responses. |
| A12 | **Header / signature injection.** Header values carry `\r\n`, `,` or `/` that corrupt the `Credential=` field (VinylDNS parses it by regex) or the logs. | T5 | L/M | Strict charset validation on every credential header. Reject duplicate credential headers (as rmcp already does for session IDs, `tower.rs:1387`). Log through structured fields. |
| A13 | **DoS.** Unlimited sessions (F10), 4 MiB bodies, slowloris, DNS fan-out (F5/F6: 1000 RRsets × unbounded NS × UDP+TCP), 300 s `wait_for_change`, system-resolver floods from huge `nameservers` lists, filling the plan store (F3). | T1, T3 | H/M | Reject unauthenticated requests **before** session creation and before body parsing beyond the limit. Cap sessions per principal and globally. Use a lower body limit (e.g. 256 KiB). Set header and idle read timeouts (hyper/axum). Use global and per-principal semaphores for DNS checks and waits. Cap the nameserver list. Rate-limit per principal, and only trust the client IP from `X-Forwarded-For` when a trusted proxy is configured. |
| A14 | **Prompt injection → write without a human.** T3 plants TXT or comment text that T4 reads, plans and confirms. Over HTTP stateless, elicitation is impossible (F4) and `token` mode has no human at all. | T3, T4 | H/H | Over HTTP, `token` mode must be refused for writes unless explicitly overridden (and documented as unsafe). Prefer protocol versions/sessions where elicitation works. Where it doesn't, documentation and startup logs must say that the client's approval prompt is the only gate. Keep plan → confirm. Previews must show the exact body. |
| A15 | **Policy/allowlist bypass when shared.** The policy file and `ENABLE_WRITES/ADMIN` are global, so every principal gets the admin tool surface and the same policy. | T3 | M/M | Document that the policy is server-wide. VinylDNS ACLs remain the per-user control. SHOULD support per-principal tool sets/policy in B. Never let a request header widen tools or policy. |
| A16 | **Cross-user cache poisoning / leakage.** A future shared zone cache or resolver cache leaks zone existence (a timing/oracle signal) or serves one user's view to another. | T3 | M/M | Keep caches per call (F7). Any longer-lived cache must be keyed by principal, or contain only public DNS data. No result may depend on another principal's earlier calls. |
| A17 | **Zone-existence oracle.** Different errors or timing for "zone missing" vs "not permitted" across users. | T3 | L/L | Pass VinylDNS's answer through unchanged. Don't add a server-side lookup that runs with other credentials. Residual otherwise. |
| A18 | **TLS downgrade / plaintext listener.** Binding `0.0.0.0` over plain HTTP sends keys (A) or bearer tokens (B) in clear. | T1, T6 | M/H | Default bind is `127.0.0.1`. A non-loopback bind without TLS or an explicit proxy flag is a **startup error**. |
| A19 | **Compromised reverse proxy rewrites requests or answers elicitations.** | T6 | L/H | Residual risk (equivalent to a compromised client). Document that the proxy is fully trusted, and recommend end-to-end TLS or mTLS to the backend. |

## 4. Acceptance criteria (checkable)

**Transport and exposure**
1. MUST default to stdio. HTTP is opt-in (`--http`/env), and the default bind is `127.0.0.1`.
2. MUST refuse to start on a non-loopback bind unless TLS is configured or an explicit trusted-TLS-proxy flag is set.
3. MUST keep Host validation on. For non-loopback, it MUST require an explicit `allowed_hosts` list. It MUST NOT call `disable_allowed_hosts`.
4. MUST call `enforce_origin_validation()`, so a present `Origin` not on a configured list → 403.
5. MUST set `max_request_body_bytes` ≤ 1 MiB (SHOULD be 256 KiB), plus header-read and idle timeouts, and a global and per-principal session cap.
6. MUST require `https` for a non-loopback `VINYLDNS_API_URL` in HTTP mode, and set `redirect::Policy::none()`.
7. MUST take the API URL, signing region/service, policy and tool set only from server config, never from a request.

**Authentication and isolation**
8. MUST authenticate every POST/GET/DELETE (including SSE resume) before dispatch. A missing or invalid credential → 401 with no session created.
9. MUST bind each session to one principal and reject a request whose principal ≠ the session's principal (403/404).
10. MUST NOT fall back to env or server keys when per-user credentials are absent.
11. MUST store the principal in each `PendingChange`. `list`/`peek`/`take`/`discard` MUST be principal-scoped, and a non-owner MUST get the same response as a missing token.
12. MUST apply a confirmed plan with the **creator's** credentials, and only for the creator.
13. MUST enforce per-principal plan quotas (no global 100 shared across users).
14. MUST keep any cache per call or principal-keyed.
15. (A) MUST validate credential header charset and length, reject duplicates, and return one generic auth error. (B) MUST validate iss/aud/exp/nbf/alg, MUST NOT pass tokens through, MUST map `(iss, sub)` to per-user keys, and MUST send unmapped identities 403. MUST serve RFC 9728 metadata.

**Secrets**
16. MUST NOT log credential headers, bearer tokens, session IDs or signed `Authorization` values at any log level, including `debug`/`trace` and request-trace middleware.
17. MUST zeroize per-session secrets when the session closes, and SHOULD disable core dumps in HTTP mode.
18. (B) MUST store keys encrypted at rest with restrictive permissions, and document rotation and revocation.
19. MUST update `docs/SECURITY.md` (F17) and `CONFIGURATION.md` for the new trust model.

**Outbound (SSRF/DoS)**
20. MUST apply a post-resolution address policy to every caller-supplied DNS target in HTTP mode (deny loopback, link-local incl. 169.254.169.254, unspecified, multicast; private only if CIDR-allowlisted; port 53 unless allowlisted), OR disable caller-supplied targets over HTTP.
21. MUST cap `nameservers` + `nameserver_addresses` entries (≤10) and the addresses per host.
22. MUST bound concurrent DNS-check and `wait_for_change` calls per principal and globally.
23. MUST refuse `VINYLDNS_MCP_CONFIRMATION=token` with writes over HTTP unless overridden by an explicitly named unsafe flag, and MUST log loudly when writes rely only on client tool approval.

**Tests that must exist (negative unless noted)**
- T-1 Bad `Host` → 403. Foreign `Origin` → 403. No `Origin` + valid auth → OK.
- T-2 No or invalid credentials on initialize, tools/call, GET SSE and DELETE → 401, with no session created (session count unchanged).
- T-3 User X's session ID with Y's credentials → rejected. X's session ID with no credentials → rejected.
- T-4 Y can't see X's plan in `list_pending_changes`. Y's `confirm_change`/`discard_pending_change` with X's token → "not found", and X's plan is still pending afterwards.
- T-5 A confirmed plan is sent signed with the creator's access key (assert against a mock VinylDNS).
- T-6 `Last-Event-ID` resume from another principal → rejected.
- T-7 `nameservers` = `127.0.0.1`, `[::1]:53`, `169.254.169.254`, `10.0.0.1` (not allowlisted), and a hostname resolving to 127.0.0.1 → refused before any packet is sent. An 11-entry list → refused.
- T-8 Body over the limit → 413. More sessions than the cap → refused. Slow headers → connection closed.
- T-9 Log capture at `trace` during auth success and failure contains no secret, token, session ID or `Authorization` value.
- T-10 Non-loopback bind without TLS → startup error. `http://` remote API URL in HTTP mode → startup error. `token` mode + writes + HTTP → startup error.
- T-11 A VinylDNS 3xx response is not followed.
- T-12 (A) CRLF, comma or slash in the access key → 400/401 with no outbound call. Wrong key and unknown key give byte-identical errors.
- T-13 (B) Wrong `aud`, expired token, `alg=none`, other issuer, unmapped `sub` → 401/403.
- T-14 Stdio behaviour is unchanged (positive regression).

## 5. Out of scope / residual risk (must be documented)
- VinylDNS replay (no `X-Amz-Date` freshness check, F14) and its non-constant-time signature compare. This is upstream; mitigate with TLS.
- VinylDNS keys are unscoped and long-lived. Design A spreads them to every client config. Recommend dedicated low-privilege VinylDNS users.
- A compromised client or proxy can answer elicitations. A user who approves without reading.
- Stateless 2026-07-28 clients have no server-side human confirmation (F4, task 53).
- The policy file is server-wide, not per user (unless B adds per-principal policy).
- DNS queries reveal looked-up names to the queried servers (already in SECURITY.md).
- Zone-existence differences that VinylDNS itself exposes.
- Multi-instance deployments behind a load balancer (rmcp `session_store`, a shared plan store) are out of scope for v0.3.0 unless the design claims them. If claimed, the plan store must remain principal-bound and must not persist secrets.
