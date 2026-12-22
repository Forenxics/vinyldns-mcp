# Task 22: final red-team ruling on design A v2

Inputs: `design-a-v2.md`, `rebuttal-b.md` (7 leave-room items), and my `attack.md` RC1-RC8. I checked v2's claims
against `vinyldns-mcp` @ `ffc78b6` (confirmed with `git log`), rmcp 3.16.0 and reqwest 0.13.5. Read-only.

**Verdict: design A v2 is accepted for v0.3.0 once the 5 MUST changes in §4 are made.** None of them changes the
architecture.

## 1. Rulings on the two modifications

### RC1': private ranges allowed by default for discovered NS and glue. **Accepted**, with three conditions.

Why I accept it:
- Port 53 is fixed for every non-operator target. Discovered targets already use 53 (`dns.rs:589`,
  `delegation.rs:226`). v2 applies the same rule to caller targets.
- The payload is a DNS query. So a private address yields at most one bit: "something answers DNS on port 53 there".
- Metadata and loopback are always denied, and caller targets are off by default.
- Denying RFC 1918 by default would break the tools' main use, checking internal primaries (`CONFIGURATION.md`,
  `VINYLDNS_MCP_DNS_NAMESERVERS` notes).

The residual also covers a path neither of us named before: `check_forward_reverse` follows PTR names into live
zones and queries their discovered servers (`fwdrev.rs:242-257`). Whoever controls public DNS for such a zone can
point it at private IPs, on port 53 only. Same class, same verdict.

Conditions:
- **C1.** A `VINYLDNS_MCP_DNS_ALLOWED_NETS` entry **without a port means port 53 only**, never any port. Only an
  explicit `cidr:port` widens the port. v2 §4 leaves this ambiguous ("53, unless `addr:port` is in
  `_ALLOWED_NETS`"). A test must cover it.
- **C2.** Caller-supplied targets (when `_DNS_CALLER_TARGETS=true`) **never** get the private-by-default
  allowance. v2's table already says this; keep it, and test it (`10.0.0.1:53` as a caller target without
  `_ALLOWED_NETS` → `refused_by_policy`).
- **C3.** SECURITY.md lists "port-53 reachability of private addresses, through glue, discovered NS or PTR
  follow-up, outside strict mode" as a residual risk, and recommends strict mode for multi-tenant servers.

### RC6': access key `^[A-Za-z0-9]{8,128}$`, secret `^[\x21-\x7E]{8,128}$`. **Accepted.**

- The goal of RC6 was keeping `/`, `,`, `=`, spaces and control characters out of `Credential={access}/…`
  (`signer.rs:96`) and out of the logs. The alphanumeric class does that whatever the length.
- `okAccessKey` (11 characters, `scripts/smoke_test.py:18`) justifies the lower bound of 8.
- The secret is never emitted, so printable ASCII is fine.
- Condition: unit tests at 7, 8, 128 and 129 characters for both headers.

## 2. Does v2 implement RC1-RC8 correctly? (verified)

| RC | Status | Evidence / notes |
|---|---|---|
| RC1 DNS policy | **Correct** (with C1-C3) | The choke point is real. Every packet goes through `dns::query`/`query_message`, and the call sites are exactly `dns_check.rs:193`, `delegation.rs:190,192,254,470` and `fwdrev.rs:257` (grep; no others outside tests, `dns.rs:849`). A type-enforced `Target` makes a missed site a compile error. Resolve-once-then-query holds: specs are resolved to a `SocketAddr` before querying (`dns_check.rs:143-147`). Mapped and NAT64 normalisation is a good addition. Gap: see N3. |
| RC2 limiter | **Correct**, one gap | The known-good set beats the team lockout, and the right-most untrusted `X-Forwarded-For` hop is the correct algorithm. Gaps: N1 (revoked keys) and N2 (ak_tag lockout after a restart). |
| RC3 logs | **Correct** | Only `ak_tag` is logged before validation. Session IDs and tokens are logged as hashes. The `tool_call` field name is covered under §3 item 7. |
| RC4 API transport | **Correct** | `remove_sensitive_headers` strips `Authorization` on a cross-host, cross-port or cross-scheme redirect (`reqwest-0.13.5/src/redirect.rs:239-251`, verified). My F16 is resolved as "not a key leak". `Policy::none()` plus the startup error on remote `http://` meet criterion 6. |
| RC5 `token` mode | **Correct** | Startup error unless `=unsafe`, and a warning for `auto`. `forbids_server_requests` is at `server.rs:590` (verified). |
| RC6 headers | **Correct** | As ruled above. |
| RC7 concurrency/SSE | **Correct** | 8 per principal, 64 global; DNS 8/2; waits 32/4; a 5 s permit timeout. SSE streams close on `fp` eviction or after 1 h. |
| RC8 core dumps | **Correct** | `RLIMIT_CORE=0` + `PR_SET_DUMPABLE=0` through `rustix`. Warn-on-failure is acceptable (my criterion 17 is a SHOULD). |
| A-11 | **Correct** | The registry is written before the initialize response is returned, and `close_session` purges. |

Verified incidentals:
- The probe is the same call `check_connection` makes (`server.rs:707-708`, `GET groups?maxItems=1`).
- The quickstart DNS stub is at `127.0.0.1:19001` (`scripts/smoke_test_dns.py:22`).

## 3. New holes in v2

**N1 (Low-Medium): a revoked key stays "known-good" for 24 h.** v2 evicts the `fp` from the 60 s cache on a
VinylDNS 401 (§2.5), but does not say it is removed from the **known-good set**. Authority is not affected: VinylDNS
rejects every call. But a regenerated or locked key then keeps bypassing the failure limiter and keeps using the
2 reserved probe permits for 24 h. An attacker replaying a revoked pair can burn those permits, which starves real
users' re-probes.
→ MUST: any VinylDNS 401/403 for an `fp` removes it from both the cache and the known-good set.

**N2 (Low): ak_tag lockout of a user who isn't known-good.** Access keys are not secret: VinylDNS puts them in
error messages (`VinylDNSAuthentication.scala:164`), and v2's audit logs them. The known-good set is in memory, so
after a restart, or for a user whose key is new, an attacker who sends 10 bad secrets per 5 minutes for that access
key keeps the user at 429.
→ SHOULD: use the ak_tag bucket to slow probes for that key (e.g. at most 1 probe per 2 s) rather than block them
for 5 minutes. Or document it as a residual risk.

**N3 (Low): the server's own interface addresses aren't denied.** The deny set has "the bind address", but with a
`127.0.0.1` bind the host's own `10.x` interface address is allowed (private-by-default). That reaches local
services listening on `0.0.0.0:53`, where the network position matters most.
→ SHOULD: deny every local interface address, enumerated at startup, unless it is in `_ALLOWED_NETS`.

**N4 (Low): `/healthz?ready` is unauthenticated, skips Host/Origin, and calls VinylDNS.** v2 §2.2 step 1 exempts
`/healthz` *before* the Host/Origin checks. Any network client, or a rebinding page, can make the server hit
VinylDNS `GET /status` at will.
→ MUST: apply Host/Origin checks to `/healthz*` too, and cache the readiness result for 5 s.

**N5 (Info): `X-Forwarded-For` hops may be invalid strings.** `X-Forwarded-For` parsing must reject malformed or
non-IP entries (treat the request as "no real IP") rather than bucket them by string. Add one unit test.

I found no other new holes. The header stripping, the `Unauthenticated` template client, the fail-closed missing
`Caller`, the stateless-plan ownership rule and the version pin are sound.

## 4. B's 7 leave-room items against v2

| # | Item | In v2? | Ruling |
|---|---|---|---|
| 1a | Credentials only in `X-VinylDNS-*`; never read `Authorization`; never send `WWW-Authenticate: Bearer` | Yes (§2.1, §1.7) | — |
| 1b | **400** when both `X-VinylDNS-*` and `Authorization: Bearer` are present | **Missing** | **MUST.** Trivial, and it stops clients from coming to rely on the mix before v0.4.0. |
| 2a | `VINYLDNS_MCP_HTTP_AUTH=keys` (sole value), unknown values a startup error | **Missing** | SHOULD. Adding a defaulted variable in v0.4.0 is additive anyway, but reserving it now is free. |
| 2b | Don't use the `VINYLDNS_MCP_OAUTH_*` / `KEYSTORE_*` prefixes; mode-neutral names for shared settings | Yes (§6) | — |
| 2c | Document `_ALLOWED_ACCESS_KEYS` as keys-mode only | Not stated | SHOULD (a docs line) |
| 3 | `Owner { principal: PrincipalId, session }`, `enum PrincipalId { Local, Keys([u8;32]), … }`, whole-value equality | **Missing**: v2 has `Owner { fp, session }` plus `Owner::Local` | **MUST.** It costs the same now, avoids touching `pending.rs` again, and whole-value equality makes cross-mode matches impossible. |
| 4 | Session registry keyed by `PrincipalId` | **Missing**: `session_id → fp` (§2.3) | **MUST** (comes with #3) |
| 5a | A `CredentialResolver` trait called by the tower layer | **Missing** | SHOULD. One small trait, `resolve(&mut Parts) -> Result<Caller, AuthReject>`. The keys gate is its first implementation. |
| 5b | `Caller.scopes: ToolCeiling`, always "all" in keys mode, with a `list_tools`/`call_tool` filter hook | **Missing**: v2 delegates `list_tools` to the template | SHOULD. If added, `call_tool` must recheck the ceiling, not only `list_tools`. |
| 5c | Strip credential headers from `Parts` after resolving | Yes (§2.2 step 3) | — |
| 6 | Router allows routes beside `/mcp`; `/.well-known/*` → 404, never an MCP response | Yes ("everything else → 404", §1.4) | Add one test: `/.well-known/oauth-protected-resource` → 404. |
| 7 | Shared pieces: DNS policy, hardening, audit set, rate limiter keyed by `PrincipalId`, task-53 `requestState` with `PrincipalId` | Mostly. The limiter and audit use `fp`/`access_key`. | Key the per-principal buckets and semaphores by `PrincipalId` (MUST, comes with #3). Audit field `principal` = `principal_label()`, which is the access key in keys mode (SHOULD). |

## 5. Final remaining MUST changes (v0.3.0)

1. **`PrincipalId` everywhere** (B 3, 4, 7): `Owner { principal: PrincipalId, session: Option<SessionId> }`, used by
   the `PendingStore` API, the session registry, the per-principal buckets and semaphores, and the task-53 state.
   Plans and sessions compare the whole value.
2. **400 on `Authorization: Bearer` + `X-VinylDNS-*`** (B 1b), checked before credential validation and with a
   test.
3. **Known-good eviction** (N1): any VinylDNS 401/403 for an `fp`, from a probe or a call, removes it from the cache
   and the known-good set. Test: revoke, then confirm the limiter applies again.
4. **`ALLOWED_NETS` without a port means 53** (C1), and **caller targets never get the private default** (C2). Both
   tested.
5. **`/healthz*` behind Host/Origin, with readiness cached for 5 s** (N4).

**SHOULD:**
- N2: slow per-key probes rather than block them, or document.
- N3: deny local interface addresses.
- N5: `X-Forwarded-For` parsing test.
- C3: SECURITY.md residual.
- RC6 boundary tests.
- B 2a, 2c, 5a, 5b.
- The `/.well-known` 404 test.

With the five MUSTs, v2 meets every MUST in `threat-model.md` §4 that applies to a keys-only design (18 is n/a).
The remaining risk is the documented residual list in v2 §10 plus C3. I accept design A v2 for v0.3.0 on that
basis, and B's OAuth mode for v0.4.0 under the conditions in `attack.md` §4.
