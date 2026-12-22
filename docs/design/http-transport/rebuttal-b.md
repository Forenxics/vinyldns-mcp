# Design B rebuttal (Architect B)

## Findings

| # | Response |
|---|---|
| B-1 | **Accept: drop `HTTP_AUTH=none`.** Loopback is not an authentication boundary on shared hosts. Nothing in B depends on this mode. |
| B-2 | **Accept.** I missed it. `delegation.rs:208-226` falls back from the system resolver to glue and always probes `:53`. Adopt A's post-resolution address policy for every DNS target in HTTP mode (both modes need it). |
| B-3 | **Accept, with one change.** Make `OAUTH_ALLOWED_CLIENTS` (an `azp`/`client_id` allowlist) mandatory in OAuth mode, whether or not the IdP allows DCR. Accept `enrol` scope only from `OAUTH_ENROL_CLIENT`. The `auth_time` ≤5 min step-up check must be **configurable**, because not every IdP puts `auth_time` in access tokens [mem: Entra v2 doesn't by default]. Where it is missing, require the browser enrolment client instead. |
| B-4 | **Accept, with one change.** Reject tokens that carry `nonce`. Make `REQUIRE_AT_JWT=true` the default, with an opt-out. Refuse to start when `AUDIENCE` is in `ALLOWED_CLIENTS`. Instead of "lacks scope/scp → reject", use "lacks the configured scope claim → reject": Entra app-only tokens use `roles`. |
| B-5 | **Accept.** <br>• Metadata `issuer` must equal the configured issuer (RFC 8414 §3.3). <br>• https only, `redirect::Policy::none()`; `jku`/`x5u`/`x5c` are never used. <br>• Keep the last good JWKS when a refetch fails. Remove keys only on refetch, with a grace period of the maximum token lifetime. <br>• Refetch on an unknown `kid` once a minute globally, with a log line. Random `kid`s therefore cost one fetch a minute, which is acceptable. |
| B-6 | **Accept.** `Owner` includes the vault `key_id`. Re-enrolling invalidates outstanding plans with NotFound and a re-plan hint. |
| B-7 | **Accept.** Remove `Authorization` from `Parts` after validation, and add a log-grep test. (A must already strip `X-VinylDNS-*` the same way.) |
| B-8 | **Accept.** <br>• Vault file ≤0600 and its directory ≤0700. <br>• KEK file ≤0400, owned by the service user, not in the vault directory. <br>• `PR_SET_DUMPABLE=0` and `RLIMIT_CORE=0` in HTTP mode on Unix (both modes), through `libc`, which is already transitive. Check its licence in `cargo deny`. |
| B-9 | **Accept.** A dedicated hyper handler, never passed to rmcp or the tracing layer. 4 KiB body limit, 5 attempts per principal per hour, and an audit event on every attempt. |
| B-10 | **Accept.** Reject multiple `aud` values unless `azp` is in `ALLOWED_CLIENTS`. |
| B-11 | **Accept; I choose the option.** The auth layer parses the POST body (≤1 MiB) before rmcp. For `tools/call` without the needed scope it returns HTTP 403 with `WWW-Authenticate: Bearer error="insufficient_scope", scope=…`. A JSON array body gets 400: batching was removed in protocol 2025-06-18 [mem], and B advertises no older version that needs it. `call_tool` still checks again (defence in depth). |
| B-12 | **Accept.** The facts are right. |

None rejected. B-2 was a factual miss on my side.

## Verdict: I concede

The strongest argument for B in v0.3.0 is the following.
- A sends long-lived secret keys over the network on every request. It keeps them in every client config, and in any terminating proxy's view.
- That breaks the sentence in `docs/SECURITY.md` that says the secret "is never sent over the network".
- A key leaked from a laptop works until the user rotates it in the portal. A leaked token dies within 10 minutes.

That argument doesn't outweigh the rest.
- A has nothing secret at rest and needs no IdP.
- A is about a third of the code.
- B's benefit only arrives once users actually delete their local keys, and B can't enforce that (B-12).

**Condition:** A's v0.3.0 docs must say plainly that the secret now crosses the network (over TLS) and sits in the MCP client's config. `SECURITY.md` "Secrets handling" must say that for HTTP mode, not keep the stdio claim.

## What A must leave room for, so B lands in v0.4.0 as a minor release

1. **Headers.**
   - Credentials go only in `X-VinylDNS-Access-Key` / `X-VinylDNS-Secret-Key`, as A has them. A never reads `Authorization` and never issues a `WWW-Authenticate: Bearer` challenge.
   - A request that carries both `X-VinylDNS-*` and `Authorization: Bearer` gets **400** in v0.3.0 already. So no client can come to depend on the combination, and v0.4.0 can define it as "OAuth mode rejects X-VinylDNS-*".
   - A's 401 says only what A's own scheme needs. Use a custom `WWW-Authenticate: VinylDNS-Keys` or none, never `Bearer`.
2. **Config names.**
   - Add `VINYLDNS_MCP_HTTP_AUTH` now, with the single value `keys` (the default). Unknown values are a startup error, as existing enums are (`config.rs`).
   - v0.4.0 adds `oauth`, plus `VINYLDNS_MCP_OAUTH_*` and `VINYLDNS_MCP_KEYSTORE_*`. A must not use those prefixes.
   - The settings that apply to both modes keep their mode-neutral names: `VINYLDNS_MCP_HTTP_RATE_LIMIT`, `_MAX_SESSIONS`, `_MAX_PENDING`.
   - `VINYLDNS_MCP_HTTP_ALLOWED_ACCESS_KEYS` stays keys-mode only. Document it that way.
3. **Plan-ownership key.**
   - Don't hard-code `Owner { fp, session }`. Use `Owner { principal: PrincipalId, session: Option<SessionId> }` with `enum PrincipalId { Local, Keys([u8; 32]), /* v0.4: OAuth { subject: [u8; 32], key_id: u32 } */ }`.
   - Equality is over the whole value, so plans from different modes never match.
   - `PendingStore` (`pending.rs:127-220`) and the audit log take `&Owner` (or a `principal_label()`), never a raw `fp`.
4. **Session binding.** The session→principal registry is keyed by `PrincipalId`, not by `fp`. The "mismatch → 404, same as unknown" rule applies unchanged.
5. **Caller resolution seam.**
   - A's `Caller` / `client_for(caller)` comes from a trait, something like `CredentialResolver::resolve(&Parts) -> Result<Caller, AuthReject>`, called by the tower layer. v0.4.0 adds an OAuth resolver beside it.
   - `Caller` carries a `scopes: ToolCeiling` field that is always "all" in keys mode. The `list_tools`/`call_tool` filtering hook then exists from v0.3.0, and OAuth scopes only narrow it.
   - The layer strips credential headers from `Parts` after resolving.
6. **Routing.**
   - The HTTP router lets other routes be added beside `/mcp`. v0.4.0 needs `/.well-known/oauth-protected-resource[/mcp]` and `/enrolment`.
   - In v0.3.0 `/.well-known/*` returns 404, never an MCP response.
7. **Shared pieces built once.** DNS address policy, process hardening, the audit field set, rate limiter keyed by `PrincipalId`, and the task-53 `requestState` HMAC with the `PrincipalId` inside it.

With these seven points, B is additive: a new enum value, new variables, new routes and a new resolver, and no change to anything v0.3.0 users configure.
