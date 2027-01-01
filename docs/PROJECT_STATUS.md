# Project status

_Updated at the end of every working session._

## Current state: v0.3.0 released (2026-12-23); v0.4.0 in progress: HTTP transport (task 22), PR 1 (22a + 22b) merged, PR 2 (22c-22f) merged as PR #21 on 2026-12-28; task 22 complete; release PR merged (PR #23); release blocked by macOS runners, fix in progress (task 58)

**Last session: 2027-01-01 (session 13: v0.4.0 release, task 58)**

### Done this session
- Release PR #23 merged (version 0.4.0, changelog section, README status; task 59).
- The Release workflow failed twice (2026-12-28 and 2026-12-29): a macOS arm64 job got no
  runner ("not acquired by Runner of type hosted", GitHub notes macOS arm64 capacity
  limits), so the publish step was skipped. No tag or release was created.
- Workaround tried: macOS archives built on NoMac and all five archives handed over for a
  manual release; this session cannot create releases (HTTP 403), and the owner's manual
  publish did not go through.
- Task 58 (this PR): one macOS runner builds both macOS archives, and the release is
  published without them when no macOS runner comes; re-running the failed job adds them.
  Changelog date moved to the actual release day (2027-01-01).
- Twin review of task 58: no blocking findings; 1 should-fix (re-run deadline vs artifact
  retention: retention raised to 30 days and documented) and 5 nits, 4 taken (keep existing
  macOS assets when rebuilding, no `grep -q` in a pipe, cache key, attestation wording).
  Left as a follow-up: relative links in CHANGELOG.md break in GitHub release notes.

### Earlier (session 12: tasks 22c-22f, v0.4.0 PR 2)
- Tasks 22c and 22d implemented on `feat/22c-22d-http-transport` (not pushed yet):
  - 22c: `Transport` and `HttpConfig` in `src/config.rs` with every setting and startup
    rule of design §6 (TLS required off loopback, allowed hosts required off loopback, no
    server keys in HTTP mode, `https` API URL unless loopback, `token` confirmation with
    writes only with `=unsafe`, bounded numbers, HTTP settings refused on stdio, unknown
    `VINYLDNS_MCP_HTTP_*` refused). `--help` lists them. 14 new config tests.
  - 22d: new `src/http/` (`mod`, `gate`, `keys`, `limits`, `sessions`, `handler`):
    hyper-util listener with in-process rustls (TLS 1.2+, h2 and http/1.1), `/mcp`,
    `/healthz`, `/healthz?ready`, 404 for everything else; Host/Origin checks on every
    route; the keys gate (generic 401, 400 on Bearer plus keys, validation cache,
    known-good set, failure limiter per access key, per address and global, single-flight
    probes); 20 req/s per user; session ownership bound inside the session manager;
    session caps with 503; plans purged when a session ends; per-caller handler with tool
    permits and the `elicit` version pin; graceful shutdown; core dumps off. New
    dependencies: hyper, hyper-util, http, http-body, http-body-util, bytes, tokio-rustls
    (aws-lc-rs, already used by reqwest), rustls-pki-types, tokio-util, tower-service,
    rustix (unix); MSRV 1.89 and `cargo deny` OK.
  - Live check against the quickstart with curl: health, 404, Host/Origin 403, 401s, 400,
    tool calls signed with the caller's keys, another user's session 404, DELETE needs
    keys, version pin, session cap 503, TLS (h2, http/1.1, TLS 1.1 refused), SIGTERM drain.
  - Checks: fmt, clippy `-D warnings`, all tests (lib 136), `cargo +1.89 check`,
    `cargo deny`, and all 5 stdio smoke suites (stdio unchanged).
- Twin review of 22c/22d (round 1): decisions 1, 2, 6, 9, 11-17 agreed. 6 should-fix
  findings and 4 nits, all verified and accepted, fixed in `f9616b4`:
  - F1: HTTP/2 idle connections plus the global 1024 cap allowed an unauthenticated
    lockout. Now 64 connections per client address (IPv4 or IPv6 /64; loopback and
    trusted proxies exempt), a 60 s idle timeout that HTTP/2 pings do not reset, and a
    refusal warning at most once a minute;
  - F2: known-good callers no longer share the probe rate with unknown keys;
  - F3: only a 401, or a locked account's 403 ("Authentication Failed"), evicts keys;
  - F4/F5: list settings with no entries, and hosts or origins the gate cannot parse, are
    startup errors;
  - F6: tool permits are cancel-safe;
  - XFF: a remote untrusted peer's own address is used (its header ignored); only an
    unconfigured local proxy means "no client address"; failure limits key IPv6 by /64;
  - nits: stale readiness answer instead of queueing, unreadable Host refused, audit logs
    "unknown" for unknown tool names and adds `ip`, 401 body test compares bytes.
- 22e (`fa723b6`): `tests/http.rs`, 13 tests through the real listener (rmcp's HTTP client
  and raw requests): routes and Host/Origin, identical 401s with no probe, revoked keys,
  plan and session isolation, elicitation accept and decline, body, session and rate
  limits, the elicit pin, redirects, DNS targets (no packet sent; re-opened by an allow
  rule), shutdown. Found that rmcp's `initialize` never negotiates 2026-07-28, so the pin is
  checked through `server/discover`. Unit tests for `load_tls` and `is_auth_failure`.
  `scripts/smoke_test_http.py` (users `ok` and `dummy`, DNS targets, TLS with a self-signed
  certificate) passes live and runs in `smoke.yml` after the policy suite.
- 22f: `docs/HTTP.md` (new), and SECURITY (shared-server items 10-17), CONFIGURATION (HTTP
  table), TOOLS (`refused_by_policy`), DEVELOPMENT (module list, smoke suite), README and
  CHANGELOG updated. The 401 hint names the HTTP key headers.
- Checks on `fa723b6`: fmt, clippy, all tests (lib 147, http 13, other suites unchanged),
  `cargo +1.89 check`, `cargo deny`, all 5 stdio smoke suites and the HTTP smoke suite live.
- Twin review round 2 (of `f9616b4` and `fa723b6`): decisions 2, 3 and 6 agreed (the
  sessionless 2026-07-28 behaviour is not a hole: plans are shared only between clients
  with the same keys, and elicit mode refuses that protocol); 1 and 4 improved; 5
  disagreed on six doc points. No blocking findings. 5 should-fix findings and 5 nits, all
  verified and accepted, none disputed:
  - S1: a client that never opens its HTTP/2 flow-control window (or never reads on
    HTTP/1.1) kept a connection busy forever, and the wait after a graceful close had no
    bound. Now progress is recorded per body frame, a connection whose requests send
    nothing for 5 minutes is closed, and the close is bounded by the 10 s drain;
  - S2 (confirmed with curl): the body wrapper dropped size hints, so every response was
    chunked. A small `Body` wrapper now passes them through (Content-Length is back);
  - S3: reverse-proxy guidance per deployment shape, and a once-a-minute warning when an
    untrusted remote peer sends `X-Forwarded-For`;
  - S4: doc corrections (event stream lifetime, log field rendering, per-key slow-down
    rather than 429, HTTP/1.1 idle time, revocation timing);
  - S5: tests for shutdown with an open event stream (awaits `run`), T-9 (trace log holds
    no secret, signature, session ID or token), T-2 (no session created), and stronger
    rate-limit and protocol-pin assertions;
  - nits: the key probe uses `is_auth_failure` (a firewall's 403 is not a key failure),
    connections still open after the drain are aborted, absent audit fields are left out,
    `raw()` marks unread bodies, the idle unit test asserts the full limit.
  - The T-9 test found that rmcp logs raw session IDs at info. Over HTTP, `rmcp=warn` is now
    added to any `VINYLDNS_MCP_LOG` that does not name rmcp.
  - Not taken: the twin's optional ideas of evicting the longest-idle connection at the
    total cap and a `Notify` instead of polling; tracked below as possible follow-ups.
- Final checks: fmt, clippy, all tests (lib 149, http 14), `cargo +1.89 check`, `cargo deny`,
  HTTP and stdio smoke suites live.
- PR #21 opened 2026-12-27 and merged 2026-12-28 at the owner's request. All 7 CI checks were
  green on the head, including macOS (a runner was available this time) and the new HTTP
  step of the live smoke workflow.

### Earlier (session 11: tasks 22a and 22b, v0.4.0 PR 1)
- Tasks 22a and 22b implemented on `feat/22a-22b-owner-and-dns-policy` (v0.4.0 PR 1), with
  no stdio behaviour change:
  - 22a: plans carry an `Owner` (`PrincipalId` + session); non-owners get the same "not found"
    and the plan stays pending; limits 100 on stdio, 20 per user and 1000 in total for a
    shared store. `Signer` keeps the secret in `Zeroizing` and wipes the derived keys.
    `VinylDnsClient::with_signer`, `build` (redirect setting, optional credentials) and an
    unauthenticated mode that sends nothing. `VinylDnsServer::for_caller`,
    `with_pending_store`, `with_dns_policy` are the seams the HTTP transport will use.
  - 22b: new `src/dns_policy.rs`. `dns::query`/`query_message` take a `Target`, which only
    `AddressPolicy::admit` creates, at all 6 call sites. Always-deny set (after IPv4-mapped
    and NAT64 normalization), port 53 only, caller targets off by default and never private,
    capped at 10, `cidr[:port]` allow rules that switch on strict mode, local interfaces
    denied (new dependency `if-addrs` 0.16, MIT/BSD, MSRV and `cargo deny` OK). Refusals are
    `refused_by_policy` with no packet sent. stdio uses `Unrestricted`.
  - Twin review: 1 blocking and 5 should-fix findings, all verified and fixed:
    - an IPv4-mapped or NAT64 allow rule overflowed (debug panic, release allowed all IPv4);
      such rules now become the IPv4 range they carry, and `in_net` cannot overflow;
    - a broad allow rule (`0.0.0.0/0`, `10.0.0.0/8`) re-opened denied and local addresses;
      now only a rule inside the denied range does;
    - HMAC states were not wiped: `zeroize` features on `hmac` and `sha2`;
    - the CHANGELOG overstated the stdio effect of zeroizing; reworded;
    - `AddressPolicy` had a `Default` of `Unrestricted` (fails open); removed;
    - tests for caller-vs-discovered origin and planted glue added.
    Nits taken: more deny ranges (IPv4-compatible, SIIT, local NAT64, 6to4 of denied
    addresses, site-local, 240/4, Azure 168.63.129.16), host bits rejected in rules,
    `Owner` Debug redacts the session ID, override host entries count against the cap,
    stronger local-address test. The owner kept the plan cap per user and session.
    Left for 22f: one documented shape for `refused_by_policy` across tools.
  - Checks: fmt, clippy `-D warnings`, 176 tests (new: 17 policy, 4 store, 2 client unit;
    2 isolation and 7 policy end-to-end, which prove no packet is sent or that the refusal
    came from the policy), `cargo +1.89 check`, `cargo deny` (only the existing
    `windows-link` duplicate warning), and all 5 live smoke suites against the quickstart.
- PR #19 merged on 2026-12-23. CI: 6 of 7 checks green. The macOS job was cancelled after
  15 minutes without a hosted runner (0 steps; GitHub capacity), and this session's re-run
  request got HTTP 403, so the owner chose to merge. The same tree passed the macOS-independent
  checks, and task 58 covers release resilience to the runner shortage.

### Earlier (session 9: forward/reverse and delegation checks, tasks 32 and 33)
- PR #14 merged (tracking update) at the owner's request, after GitHub cancelled its macOS job
  for lack of a runner. Task 53 (`InputRequiredResult`) stays proposed, for v0.4.0.
- Design for tasks 32 and 33 agreed with the owner: VinylDNS first, then live DNS; shared
  addresses are a note; the zone's own NS and its subzones; plus SOA serial consistency and
  parent/child NS mismatch. The twin reviewed the design (8 changes and 9 nits, all accepted).
- Task 32: `check_forward_reverse` (forward and reverse zones, RFC 2317 classless zones and
  CNAMEs, wildcards at the closest encloser, live fallback with a reason, 60 s budget).
- Task 33: `check_delegations` (lame, unreachable and address-less nameservers, SOA serials
  with RFC 1982, NS sets from parent / VinylDNS / VinylDNS parent / child, missing and stale
  glue, `nameserver_addresses`, IPv6 fold, 60 s budget for the whole call).
- Fixed: classless zone names as `zone_id` (or `get_zone`'s `zone_name`) failed with HTTP 401
  through `/zones/name/{name}`; found by the new live test. An e2e test had pinned the broken
  path and was replaced.
- Twin review of the implementation: 16 findings. Fixed: `/` names in the resolver walk,
  local socket errors reported as lame, names delegated out of a VinylDNS zone, in-flight
  cache de-duplication, one `ip6.arpa` zone listing, a cached per-name zone-cut walk with a
  per-call resolver bounded by `VINYLDNS_MCP_DNS_TIMEOUT_SECS`, time budgets, stale-glue-only
  checks, probing child-only hosts, wildcard rules, `*` names skipped, PerName apex lookup,
  more tests and doc corrections. Three different routes went back to the twin, who agreed.
- New `scripts/smoke_test_fwdrev.py`, run in `smoke.yml`. Checks: fmt, clippy, tests (144),
  Rust 1.89, `cargo deny`, actionlint and all five live suites pass locally.
- PR #15 merged after all 7 CI checks passed (macOS included).

### Earlier (session 8: CI smoke tests and dependency checks, tasks 30 and 31)
- PR #11 merged (tracking update).
- PR #12 merged (tasks 30, 31 and 52) after all 7 CI checks passed. The first live smoke
  run on GitHub failed: the VinylDNS API image's JDK crashes on the runner's cgroup v2
  (`NullPointerException` in `CgroupV2Subsystem`). `scripts/quickstart_up.sh` now sets
  `JAVA_TOOL_OPTIONS=-XX:-UseContainerSupport` for the API, and the second run passed.
- Task 30: `smoke.yml` runs the four live smoke suites (records, DNS cross-check with drift,
  admin, policy) against the VinylDNS 0.20.2 quickstart in Docker on every pull request and
  push to main. `scripts/quickstart_up.sh` starts it from images pinned by digest (about 40 s).
- Task 31: `deps.yml` runs `cargo deny` (advisories, licenses, bans, sources; `deny.toml`) on
  every pull request and daily. Dependabot opens weekly grouped cargo and Actions updates.
- The first `cargo deny` run found RustSec advisories in `rustls`, `rustls-webpki`,
  `webpki-root-certs`, `rmcp`, `serde_json`, `url`, `tokio` and `ctutils`. All fixed by
  updating within Rust 1.89-compatible versions (listed in the CHANGELOG).
- Twin review, round 1. The twin's must-fix: `rmcp` 3.16 refuses elicitation for clients on
  MCP protocol 2026-07-28 or later. `confirm_change` now falls back to the client's tool-call
  approval in `auto` mode and refuses clearly in `elicit` mode. An end-to-end test connects a
  2026-07-28 client without `initialize` to prove both paths.
  - Also accepted: drop `chrono` now (task 52, done: the signer formats its own timestamp,
    and `rmcp` is built without default features), raise the `rmcp` minimum to 3.16, don't
    cancel smoke runs on main, `persist-credentials: false`, CHANGELOG fixes.
  - Changed from the twin's suggestion: instead of SHA-pinning every action, the pinning
    policy is documented (GitHub and common Rust actions by major tag, others by SHA).
- Twin review, round 2: no must-fix. Applied: user docs (README, TOOLS, CONFIGURATION,
  SECURITY) now say `elicit` refuses new-protocol clients; `confirm_change` checks the
  negotiated protocol version before eliciting (the rmcp error-text match is only a
  fallback); a warning when the clock is before 1970; an exhaustive date test (150,000 days);
  `persist-credentials: false` in `deps.yml`.
- Task 53 proposed: answer `confirm_change` with `InputRequiredResult` so `elicit` mode works
  with new-protocol clients. Owner decision: keep it proposed; revisit when major MCP clients
  support it (likely v0.4.0).
- Tests: 61 unit and 67 end-to-end tests pass; clippy clean; Rust 1.89 builds; `cargo deny`
  clean with no ignores; actionlint clean. Live on VinylDNS 0.20.2 with the new signer: all
  four smoke suites pass.

### Earlier (session 7: tool allowlist and write policy, tasks 28 and 29)
- PR #9 merged: the `CLAUDE.md` wording changes.
- PR #10 merged (tasks 28 and 29) after all 5 CI checks passed.
- Owner decisions for tasks 28 and 29: the policy limits writes only; the policy file is TOML;
  the allowlist takes tool names plus groups (no deny list); settings are read at startup only.
- Task 28, `VINYLDNS_MCP_TOOLS`: groups `all`, `read`, `write`, `admin`, `dns`, `wait`. It can
  only narrow, and plan tools bring their pending-change companions. Mistakes stop startup
  with a "did you mean" hint.
- Task 29, `VINYLDNS_MCP_POLICY_FILE`: writable and read-only zones, record types, TTL bounds
  and batch size. The plan store only accepts an approval from the policy, so no plan can skip
  it, and `confirm_change` checks again. Batch names are matched to the zone VinylDNS would use,
  including classless IPv4 and IPv6 reverse zones. Docs: `docs/POLICY.md`.
- **Found a VinylDNS flaw while designing this.** VinylDNS 0.20.2 deletes a record set by ID
  and authorizes the delete against the zone in the URL, so a record set in one zone can be
  deleted through another zone (confirmed live: HTTP 202, record gone). The server now refuses
  update and delete plans for a record set from a different zone. Reporting it upstream is
  the owner's decision.
- Twin review, round 1 (design):
  - Accepted: the delete bypass above; PTR zone discovery (classless IPv4, the IPv6 nibble
    window); explicit group precedence; tying the approval to the action; re-checking in
    `apply`; fail-closed lookups; TTL rules.
  - Changed from the twin's suggestion: for IPv4 classless zones, the actual zones are listed
    (accurate) instead of a rule computed from the policy alone (stricter than needed).
- Twin review, round 2 (implementation): no must-fix. Fixed:
  - the classless zone list is unsorted in VinylDNS, so a second page is refused;
  - names with `/` are looked up through the zone list;
  - non-ASCII zone patterns are rejected (punycode hint);
  - `apply` re-runs the full check;
  - the batch size is checked before any lookups;
  - docs now say what the confirm-time check does not cover.
- Tests: 57 unit tests and 66 end-to-end tests pass (22 new for the policy). Clippy is clean,
  and the build works on Rust 1.89. Live on VinylDNS 0.20.2: the new
  `scripts/smoke_test_policy.py` and the records, admin and DNS smoke tests all pass.

### Earlier (session 6: v0.3.0 plan, zone names, wait_for_change, twin review)
- Agreed the v0.3.0 plan (tasks 22, 26-33) and backlog (34-49); merged as PR #6. GitHub's
  macOS job couldn't get a runner, so the macOS checks were run on a NoMac Mac instead
  ($0.09) before merging.
- Tasks 26 and 27 (zone names for `zone_id`, `wait_for_change`) merged as PR #7.
- **New process (owner's instruction): twin review for all work**, written into `CLAUDE.md`.
  First twin review, of PR #7:
  - Accepted, each verified in the VinylDNS source:
    - `zone_active` reported done straight after an update or sync (an update never sets
      Syncing, and a failed sync puts the zone back to Active). It was replaced by
      `zone_change`, which waits on the zone change itself.
    - Transient errors ended a wait; they are now retried.
    - A timeout where the change was never found now says the IDs may be wrong.
    - The unknown-zone message was wrong (the name lookup has no access check).
    - The 60 s default timeout matched common client timeouts; it is now 30 s, with
      progress notifications.
    - A batch at PendingReview read as "done"; results now include an `outcome` field.
  - Rejected, and the twin conceded: falling back to treating non-UUIDs as IDs (VinylDNS
    always creates UUIDs) and a hidden `zone` alias (not discoverable in the schema).
  - The twin then corrected my plan: VinylDNS's failed-changes endpoint can't show a failed
    connect (it joins on the zone table), and a processed delete removes the zone's change
    history. So deletes keep `zone_deleted`.
  - Open: zone names with `/` and mixed case are allowed by VinylDNS but unverified
    (task 51).
- PR #8 merged (twin-review fixes and `CLAUDE.md`). At the owner's request, `CLAUDE.md` was
  clarified: who sends a disagreement back to the twin and that its second answer is final,
  and that a NoMac macOS run is recorded in the PR.
- Tests: 85 pass. Clippy is clean and the build works on Rust 1.89.
  - Twin's final check found one must-fix, now fixed: after a transient error the wait skipped
    its deadline check, and a hanging poll could overrun the timeout. Each poll is now limited
    to the remaining time.
  - Live (VinylDNS 0.20.2): `zone_change` after a connect (by name), an update (the new email
    was confirmed applied) and an ACL rule; `zone_deleted` after a delete. All three smoke
    tests pass.

### Earlier (session 5: v0.2.0 release)
- v0.2.0 published with 5 binaries and checksums; the first release workflow run passed.

### Earlier (session 4: DNS cross-check and release preparation)
- Merged PR #3 (DNS cross-check) after all 5 CI checks passed, including macOS and Windows
  builds of the new DNS libraries.
- DNS cross-check tools `check_record_set_dns` and `check_zone_dns`: direct authoritative
  queries (UDP with TCP fallback) and canonical comparison, verified live against BIND,
  including real drift made with nsupdate. Nameserver discovery now prefers IPv4.
- Prepared v0.2.0: version bump, dated changelog, and README status. The HTTP transport moved
  to v0.3.0, as decided by the owner.
- Release workflow: a manual run from `main` can now create the tag itself, after every build
  has passed. This is needed because this session cannot push tags, and it lets the owner
  release without local git.

### Earlier (session 3: admin and zone tools)
- Admin tier (`VINYLDNS_MCP_ENABLE_ADMIN`): batch approve/reject, zone connect/update/sync/delete,
  ACL rules; verified live, including manual-review approval by a support user.

### Earlier (session 2: release pipeline)
- Release workflow for 5 targets, with `SHA256SUMS.txt` and notes from the changelog; `--help`;
  workflow lint in CI; `docs/RELEASING.md`.

### Earlier (session 1)
- v0.1.0: 15 read tools, 8 write and pending-change tools with plan/confirm and
  elicitation; tested with unit, end-to-end and live tests; published to the
  private repository `Forenxics/vinyldns-mcp`.


### Earlier (session 10: tracking update, task 22 design, v0.3.0 release)
- PR #16 merged (tracking for tasks 32 and 33). Its first CI run caught an environment-dependent
  assertion in `scripts/smoke_test_fwdrev.py`: an unmapped nameserver named `172.17.42.1.` is
  `no_address` or `unreachable` depending on the resolver. The test now accepts either.
- Task 22 designed by an adversarial team, at the owner's request:
  - round 1: Architect A (each client sends its own VinylDNS keys), Architect B (OAuth 2.1 with
    a server-side key vault) and an independent red-team threat model;
  - round 2: the red team attacked both; verdict for A with 8 required changes;
  - round 3: rebuttals. A accepted all 8 and modified two with evidence (private nameservers
    stay reachable for discovered NS and glue; key length 8-128 because of `okAccessKey`).
    B accepted all 12 findings, conceded, and listed 7 seams A must leave for OAuth;
  - round 4: the red team's final ruling accepted A with 5 more MUSTs, all folded in.
- Main findings that shaped the design: VinylDNS 0.20.2 has only per-user HMAC key auth (no
  impersonation), so OAuth would need a vault of every user's keys; today's plan store is not
  owned by anyone (harmless on stdio, a cross-user confirm on a shared server); the DNS check
  tools can be aimed at any address (via `nameservers`, `nameserver_addresses`, NS and glue);
  rmcp's server side has no OAuth support and no session cap.
- Owner decisions: in-process TLS required for non-loopback binds; caller DNS targets off by
  default over HTTP; stdio follow-ups as new tasks 54 and 55; OAuth as task 56; release tasks
  26-33 as v0.3.0 now and move task 22 to v0.4.0.
- Design committed as `docs/design/http-transport/` (final design plus the full review record).
- v0.3.0 prepared (version, dated changelog, README status, tracking) and merged as PR #17
  with all 7 CI checks green.
- v0.3.0 released on 2026-12-23 from `d6f9e8b`: 5 binaries and `SHA256SUMS.txt`; the Linux
  x86_64 archive was downloaded, its checksum verified and `--version` checked.
  - This session cannot start workflows or push tags (both HTTP 403), so the owner starts
    releases.
  - The first run failed before publishing: GitHub had no macOS runner for 15 minutes, and
    nothing was published. The owner re-ran the failed jobs, and attempt 2 passed.
  - A macOS build on the owner's NoMac Mac was tried and abandoned: this sandbox cannot
    reach `nomac.app` to upload the source, and the private repository needs a token to
    clone. Cost $0.41. CI had already passed on macOS (Apple silicon) for the same tree.
  - Proposed task 58: let releases publish without waiting for macOS runners.
### Next steps
1. Owner: create tag `v0.1.0` on commit `b88d355` (task 16c), so the changelog's 0.1.0 link works.
2. Try the released binary in Claude Code or Claude Desktop with a real user (task 17).
3. Merge the task 58 PR, then the owner runs **Actions → Release → Run workflow** on `main`
   with `v0.4.0` (task 59). If the macOS archives are missing, re-run the failed jobs.
4. Then the stdio follow-ups (54, 55), and task 53 when clients support it.

### Decisions
- Private repository `Forenxics/vinyldns-mcp`.
- SemVer and Keep a Changelog.
- v0.2.0 scope: tasks 16, 19, 20, 23. The HTTP transport (22) moved to v0.3.0 on 2026-10-08.
- v0.3.0 scope (agreed 2026-12-17): tasks 22 and 26-33. On 2026-12-22 the owner released
  26-33 as v0.3.0 and moved 22 to v0.4.0.
- Task 22 (2026-12-22): each HTTP client sends its own VinylDNS keys in `X-VinylDNS-*` headers
  over in-process TLS; no server-held credential; per-user ownership of plans, sessions and
  limits; DNS address policy over HTTP with caller targets off by default; OAuth later (task 56).
- Backlog (added 2026-12-17): tasks 34-49 are optional and unscheduled; pick from them when planning v0.4.0 and later.
- Tasks 28 and 29 (2026-12-18): the policy limits writes only; TOML; tool names plus groups,
  no deny list; read at startup only.
- DNS cross-check queries authoritative servers directly (not the system resolver), so caches cannot hide drift.
- Tasks 32 and 33 (2026-12-22): VinylDNS is read first and live DNS is the fallback; shared
  addresses are a note; `check_delegations` covers the zone and its subzones; no extra
  parameters for test hermeticity (the e2e parent lookup really reaches the root servers).

### Known limitations
- The HTTP transport (task 22) is merged but not released yet (v0.4.0).
  Sessions and plans are in memory per process, so it runs as one instance (or with users
  pinned to an instance). Clients on protocol 2026-07-28 have no sessions, so their plans
  belong to the user rather than to one client.
- At the total connection cap (1024) new connections are refused; an attacker with 16 or
  more addresses could fill it until the idle timeouts free slots. Possible follow-up:
  evict the longest-idle or never-authenticated connection instead.
- Plans live in memory and are lost when the server restarts. This is intended:
  a stale plan should not survive a restart.
- No group management tools yet (task 21).
- Zone connections (TSIG keys) can be set when connecting a zone, but not changed by `plan_update_zone`.
- The DNS cross-check only goes from VinylDNS to DNS; records that exist only in DNS are found by `plan_sync_zone`.
- `check_forward_reverse`: the live fallback walks up label by label, so the first IPv6 address
  in a network costs about 20 resolver queries; wildcard checks are one level only in zones of
  more than about 2000 record sets.
