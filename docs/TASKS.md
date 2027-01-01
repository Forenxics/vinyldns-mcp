# Project timeline and task list

Stages: **Waiting** → **Started** → **In progress** → **Testing** → **Completed**.
When a task finishes, its stage is set to **Completed** and the date is recorded.

## Timeline

| Date | Milestone |
|---|---|
| 2026-10-04 | Feasibility check: no existing VinylDNS MCP server found (web, package registries, MCP directories) |
| 2026-10-04 | Decisions: Rust, read + write with confirmation, separate repository, SemVer + changelog |
| 2026-10-04 | v0.1.0 implemented, tested (unit, end-to-end, live against VinylDNS 0.20.2) and documented |
| 2026-10-04 | v0.2.0 scope agreed: release binaries, admin tools, live DNS cross-check, HTTP transport |
| 2026-10-04 | v0.2.0 started: release workflow (task 16) |
| 2026-10-08 | PR #1 (release workflow, CI fixes) merged; admin and zone tools implemented (tasks 19, 20) |
| 2026-10-08 | PR #2 (admin and zone tools) merged; DNS cross-check implemented (task 23) |
| 2026-10-08 | PR #3 (DNS cross-check) merged; v0.2.0 release prepared; HTTP transport moved to v0.3.0 |
| 2026-11-14 | **v0.2.0 released**: 5 prebuilt binaries, `SHA256SUMS.txt` and provenance attestations; first release workflow run passed on the first attempt |
| 2026-12-17 | v0.3.0 scope extended: tasks 26-33 added alongside the HTTP transport (22) |
| 2026-12-17 | Backlog: tasks 34-49 added as optional, unscheduled ideas |
| 2026-12-17 | PR #7 (tasks 26, 27) merged; twin review adopted for all work (`CLAUDE.md`); first twin review led to the `zone_change` redesign |
| 2026-12-18 | PR #8 (twin-review fixes, `CLAUDE.md`) merged; `CLAUDE.md` wording clarified at the owner's request |
| 2026-12-18 | PR #9 merged; tasks 28 and 29 (tool allowlist, write policy) built after two twin reviews and merged as PR #10; VinylDNS wrong-zone delete flaw found |
| 2026-12-18 | Tasks 30 and 31 (CI smoke tests, `cargo deny`, Dependabot) merged as PR #12 after a JDK cgroup v2 workaround for the CI quickstart; `chrono` dropped (task 52); task 53 proposed |
| 2026-12-22 | Tasks 32 and 33 (`check_forward_reverse`, `check_delegations`) designed with the owner, twin-reviewed (design and implementation), tested live and merged as PR #15 with all 7 CI checks green; classless zone names fixed |
| 2026-12-22 | Task 22 design (HTTP transport) produced by an adversarial team: two competing designs (per-user keys, OAuth), an independent threat model, an attack round, rebuttals and a final ruling. Per-user keys chosen; OAuth deferred. Approved by the owner, with in-process TLS and caller DNS targets off by default |
| 2026-12-22 | Owner decision: release tasks 26-33 as **v0.3.0** now; task 22 moves to v0.4.0. v0.3.0 release prepared (PR #17, merged with all 7 CI checks green) |
| 2026-12-23 | **v0.3.0 released**: 5 prebuilt binaries and `SHA256SUMS.txt`, tag on `d6f9e8b`. The first release run failed before publishing because GitHub had no macOS runner (nothing was published); the owner re-ran the failed jobs and the second attempt passed |
| 2026-12-23 | Tasks 22a and 22b implemented (v0.4.0 PR 1): plan ownership and limits, zeroized signer, per-caller client, DNS outbound address policy; stdio unchanged |
| 2026-12-23 | PR #19 merged (tasks 22a, 22b). 6 of 7 checks green; the macOS job never got a hosted runner (0 steps) and could not be re-run from the session, so the owner chose to merge |
| 2026-12-24 | Tasks 22c and 22d implemented (v0.4.0 PR 2, part 1): HTTP configuration, listener with TLS, key gate, session ownership, limits, health routes, hardening; checked live against the quickstart; twin review next |
| 2026-12-24 | Twin review of 22c/22d: 6 should-fix findings and 4 nits, all accepted and fixed (per-client connection cap and idle timeout, probe rate, auth-failure eviction, cancel-safe permits, list validation, XFF rule) |
| 2026-12-24 | Tasks 22e and 22f implemented: `tests/http.rs` (13 end-to-end tests), `scripts/smoke_test_http.py` in `smoke.yml` (passes live), `docs/HTTP.md` and doc updates; twin review round 2 |
| 2026-12-24 | Twin review round 2: 5 should-fix findings and 5 nits, all accepted and fixed (stalled-connection timeout, Content-Length kept, proxy docs and warning, doc corrections, more tests); a new trace-log test found rmcp logging raw session IDs at info, so `rmcp=warn` is now forced over HTTP |
| 2026-12-28 | PR #21 merged (tasks 22c-22f, v0.4.0 PR 2): all 7 CI checks green, including macOS and the new live HTTP smoke suite. Task 22 is complete; v0.4.0 is ready to release |
| 2026-12-28 | v0.4.0 release prepared (version, changelog section, README status); task 59 |
| 2027-01-01 | v0.4.0 release runs stopped twice on missing macOS runners; task 58 (release workflow resilience) started |

## Tasks

| # | Task | Stage | Completed |
|---|---|---|---|
| 1 | Research: existing VinylDNS MCP servers or clients | Completed | 2026-10-04 |
| 2 | Choose language and SDK (Rust + `rmcp` 3.5) | Completed | 2026-10-04 |
| 3 | SigV4 signer compatible with VinylDNS, plus Python reference port | Completed | 2026-10-04 |
| 4 | Configuration from environment, with validation and secret redaction | Completed | 2026-10-04 |
| 5 | Signed HTTP client with error hints | Completed | 2026-10-04 |
| 6 | Read tools (15) | Completed | 2026-10-04 |
| 7 | Plan/confirm write workflow and pending-change store | Completed | 2026-10-04 |
| 8 | Elicitation-based human confirmation (`auto`/`elicit`/`token`) | Completed | 2026-10-04 |
| 9 | Write tools: record set create/update/delete, batch submit/cancel | Completed | 2026-10-04 |
| 10 | Unit tests (18) and end-to-end MCP tests (12) | Completed | 2026-10-04 |
| 11 | Live smoke test against the VinylDNS quickstart | Completed | 2026-10-04 |
| 12 | Documentation (README, configuration, tools, security, development) | Completed | 2026-10-04 |
| 13 | CHANGELOG + SemVer process | Completed | 2026-10-04 |
| 14 | CI workflow (fmt, clippy, test, build) | Completed | 2026-10-04 |
| 15 | Create GitHub repository (private `Forenxics/vinyldns-mcp`) and push v0.1.0 | Completed | 2026-10-04 |
| 16 | v0.2.0: release workflow with prebuilt binaries for Linux/macOS/Windows on tag | Completed | 2026-11-14 |
| 16e | Release workflow: manual run creates the tag after successful builds (the session cannot push tags) | Completed | 2026-11-14 |
| 16a | `--help` flag and stricter argument handling | Completed | 2026-10-04 |
| 16b | CI: workflow lint (actionlint) and changelog script tests | Completed | 2026-10-04 |
| 16d | Fix CI: MSRV 1.88 → 1.89 (uuid), actions moved to Node 24 versions | Completed | 2026-10-04 |
| 16c | Tag `v0.1.0` on GitHub (the session cannot push tags; owner creates it) | Waiting | |
| 17 | Test with Claude Code / Claude Desktop end to end (elicitation dialog UX) | Waiting | |
| 18 | Optional: Docker image | Waiting | |
| 19 | v0.2.0: admin tools: approve/reject batch changes (support/super users) | Completed | 2026-10-08 |
| 20 | v0.2.0: zone tools: connect/update/sync/delete zone, ACL rules | Completed | 2026-10-08 |
| 20a | `VINYLDNS_MCP_ENABLE_ADMIN` setting; `list_deleted_zones`, `list_backend_ids` read tools | Completed | 2026-10-08 |
| 20b | Live admin smoke test (`scripts/smoke_test_admin.py`) | Completed | 2026-10-08 |
| 21 | Optional: group management tools (create group, add/remove members) | Waiting | |
| 22 | v0.4.0: streamable HTTP transport for shared/remote deployment, each user sending their own VinylDNS keys ([design](design/http-transport/design-final.md)) | Started (design approved 2026-12-22; moved from v0.3.0 to v0.4.0 on 2026-12-22) | |
| 22a | v0.4.0, PR 1: refactor with stdio unchanged: zeroized signer, per-caller VinylDNS client, plan store owned by `PrincipalId`/`Owner` with per-owner caps | Completed (PR #19) | 2026-12-23 |
| 22b | v0.4.0, PR 1: DNS outbound address policy (type-enforced `Target`, port 53, always-deny set, caller targets off over HTTP, strict mode) | Completed (PR #19) | 2026-12-23 |
| 22c | v0.4.0, PR 2: HTTP configuration and startup rules (`VINYLDNS_MCP_TRANSPORT`, `VINYLDNS_MCP_HTTP_*`) | Completed (PR #21) | 2026-12-28 |
| 22d | v0.4.0, PR 2: HTTP listener with in-process TLS, key gate, session and plan isolation, limits, health routes, hardening | Completed (PR #21) | 2026-12-28 |
| 22e | v0.4.0, PR 2: in-process HTTP e2e tests (`tests/http.rs`) and a live two-user smoke test in `smoke.yml` | Completed (PR #21) | 2026-12-28 |
| 22f | v0.4.0, PR 2: docs (`docs/HTTP.md`, SECURITY, CONFIGURATION, README, TOOLS, DEVELOPMENT, CHANGELOG) | Completed (PR #21) | 2026-12-28 |
| 23 | v0.2.0: live DNS cross-check tool (compare VinylDNS data with what resolvers return) | Completed | 2026-10-08 |
| 23a | Prefer IPv4 nameserver addresses (found while testing: IPv6-first failed on IPv4-only hosts) | Completed | 2026-10-08 |
| 24 | Optional: publish to crates.io and MCP registries | Waiting | |
| 25 | Optional: offer the server upstream to the VinylDNS project | Waiting | |
| 26 | v0.3.0: accept zone names wherever a zone ID is taken (looked up automatically); fewer ID mix-ups, especially for small local models | Completed | 2026-12-17 |
| 27 | v0.3.0: `wait_for_change` tool: poll a record set or batch change until Complete or Failed, instead of the model looping itself | Completed | 2026-12-18 |
| 28 | v0.3.0: tool allowlist setting (`VINYLDNS_MCP_TOOLS=...`): register only the tools a given agent needs | Completed | 2026-12-18 |
| 29 | v0.3.0: local policy file: allowed zones, record types, TTL bounds and maximum changes per confirmation, plus read-only zone allowlists, on top of VinylDNS permissions | Completed | 2026-12-18 |
| 30 | v0.3.0: run the live quickstart smoke tests (records, admin, DNS) in CI on every pull request | Completed | 2026-12-18 |
| 31 | v0.3.0: `cargo audit` / `cargo deny` in CI and Dependabot for dependency and GitHub Actions updates | Completed | 2026-12-18 |
| 32 | v0.3.0: forward/reverse consistency check (A/AAAA records without a matching PTR, PTRs that don't resolve back) | Completed (PR #15) | 2026-12-22 |
| 33 | v0.3.0: lame delegation check (NS records pointing at servers that don't answer authoritatively) | Completed (PR #15) | 2026-12-22 |
| 34 | Optional: MCP prompts: ready-made workflows the client shows as commands (audit zone, plan a migration, explain a batch change) | Waiting (backlog, unscheduled) | |
| 35 | Optional: MCP resources: zones and docs exposed as readable resources a client can attach without tool calls | Waiting (backlog, unscheduled) | |
| 36 | Optional: `plan_revert_change`: undo a record set change by restoring its previous state from VinylDNS's change history | Waiting (backlog, unscheduled) | |
| 37 | Optional: Batch pre-flight check: test each change against existing records (conflicts, CNAME clashes, missing owner group) before submission, since VinylDNS has no dry run | Waiting (backlog, unscheduled) | |
| 38 | Optional: Local audit log: JSONL file of every plan, confirmation and decline (who, what, when, applied or not) | Waiting (backlog, unscheduled) | |
| 39 | Optional: SOA serial consistency check: compare serials across nameservers to catch secondaries that stopped updating | Waiting (backlog, unscheduled) | |
| 40 | Optional: DNSSEC sanity check: DS against the child zone's DNSKEY, and signatures close to expiring | Waiting (backlog, unscheduled) | |
| 41 | Optional: CAA check: show which certificate authorities may issue certificates for each name | Waiting (backlog, unscheduled) | |
| 42 | Optional: Export a zone as a BIND zone file (read-only; backups, reviews, migrations) | Waiting (backlog, unscheduled) | |
| 43 | Optional: Import a BIND zone file or CSV as a reviewable batch change plan | Waiting (backlog, unscheduled) | |
| 44 | Optional: `resolve_name` tool: resolve any name and follow CNAME chains (e.g. finding CNAMEs to deleted cloud resources) | Waiting (backlog, unscheduled) | |
| 45 | Optional: `find_references` tool: find every record whose data mentions a name or IP range (decommissioning, impact of a delete) | Waiting (backlog, unscheduled) | |
| 46 | Optional: Scheduled drift report: run `check_zone_dns` across all zones and write a dated report | Waiting (backlog, unscheduled) | |
| 47 | Optional: Fuzz tests for request signing and record canonicalization | Waiting (backlog, unscheduled) | |
| 48 | Optional: SBOM (software bill of materials) attached to each release | Waiting (backlog, unscheduled) | |
| 49 | Optional: Signed and notarized macOS and Windows binaries (needs paid Apple and Windows signing certificates) | Waiting (backlog, unscheduled) | |
| 50 | Process: twin review for all work, written into `CLAUDE.md` | Completed | 2026-12-18 |
| 51 | Verify zone names with `/` (classless reverse zones) and mixed case against a real VinylDNS | Waiting (backlog, unscheduled) | |
| 52 | Drop the `chrono` dependency (unmaintained, RUSTSEC-2026-0543): the signer formats its own timestamp and `rmcp` is built without default features | Completed | 2026-12-18 |
| 53 | Proposed: support MCP protocol 2026-07-28 confirmation by answering `confirm_change` with `InputRequiredResult` (multi-round tool results) instead of elicitation, so `elicit` mode works with new clients | Waiting (proposed; owner: revisit when major MCP clients support `InputRequiredResult`, likely v0.4.0) | |
| 54 | stdio hardening: the VinylDNS client follows no redirects, and a plain `http://` API URL to a remote host is refused unless explicitly allowed, instead of only a warning (task 22 review, finding A-4) | Waiting (owner: add as a task, 2026-12-22) | |
| 55 | stdio: optional DNS outbound address policy (the task 22b policy, opt-in for stdio) | Waiting (owner: add as a task, 2026-12-22) | |
| 56 | OAuth mode for the HTTP transport (design B: OAuth 2.1 resource server and self-enrolment key vault), built on task 22's seams, with the review's conditions | Waiting (after task 22; release not set) | |
| 57 | Release v0.3.0 (tasks 26-33, 52) | Completed | 2026-12-23 |
| 58 | Release workflow resilience: one macOS runner builds both macOS archives; publish the Linux and Windows builds when no macOS runner is available, and add the macOS archives by re-running the failed job | Testing (PR open; first real test is the v0.4.0 release) | 2027-01-01 |
| 59 | Release v0.4.0 (task 22, the HTTP transport) | In progress (release runs on 2026-12-28 and 2026-12-29 stopped on missing macOS runners; waits on task 58) | 2026-12-28 |
