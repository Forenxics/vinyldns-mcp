# Project status

_Updated at the end of every working session._

## Current state: v0.2.0 released; v0.3.0 in progress (tasks 26 and 27 awaiting review)

**Last session: 2026-12-17 (session 6: v0.3.0 plan, zone names, wait_for_change)**

### Done this session
- Agreed the v0.3.0 plan (tasks 22, 26-33) and backlog (34-49); merged as PR #6. GitHub's
  macOS job couldn't get a runner, so the macOS checks were run on a NoMac Mac instead (all
  passed, cost $0.09) before merging.
- Task 26: zone names work wherever a tool takes `zone_id`. They are resolved with
  `GET /zones/name/{name}`, and plans store the UUID. Test fixtures now use UUID zone IDs.
- Task 27: `wait_for_change` (record set change, batch change, zone_active, zone_deleted),
  with backoff and a timeout that returns `done: false`. Follow-up hints point to it.
- Bug found by live testing and fixed: `zone_active` by name failed right after a connect,
  because the name isn't known yet. It now polls by name and treats 404 as "not ready yet".
- Tests: 72 pass, 15 of them new (9 end-to-end, 6 unit).
  Clippy is clean, the build works on Rust 1.89, and actionlint passes.
  - Live against the VinylDNS 0.20.2 quickstart: the record, admin and DNS smoke tests pass,
    now using zone names and `wait_for_change` (2 polls, about 1 s, per record change).
  - Connect `dummy.` → `zone_active` by name: 2 polls. Delete → `zone_deleted` by ID: 1 poll,
    and the zone was confirmed gone.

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

### Next steps
1. Owner: create tag `v0.1.0` on commit `b88d355` (task 16c), so the changelog's 0.1.0 link works.
2. Try the released binary in Claude Code or Claude Desktop with a real user (task 17).
3. v0.3.0, in suggested order:
   - zone names instead of IDs and `wait_for_change` (tasks 26, 27): done, awaiting PR review;
   - tool allowlist and local policy file (28, 29): safe delegation, which the shared HTTP
     transport will need anyway;
   - live smoke tests and `cargo audit` in CI (30, 31): protect everything else;
   - forward/reverse and lame-delegation checks (32, 33);
   - HTTP transport (22), which needs a per-user authentication design.

### Decisions
- Private repository `Forenxics/vinyldns-mcp`.
- SemVer and Keep a Changelog.
- v0.2.0 scope: tasks 16, 19, 20, 23. The HTTP transport (22) moved to v0.3.0 on 2026-10-08.
- v0.3.0 scope (agreed 2026-12-17): tasks 22 and 26-33.
- Backlog (added 2026-12-17): tasks 34-49 are optional and unscheduled; pick from them when planning v0.4.0 and later.
- DNS cross-check queries authoritative servers directly (not the system resolver), so caches cannot hide drift.

### Known limitations
- stdio transport only (one user per process).
- Plans live in memory and are lost when the server restarts. This is intended:
  a stale plan should not survive a restart.
- No group management tools yet (task 21).
- Zone connections (TSIG keys) can be set when connecting a zone, but not changed by `plan_update_zone`.
- The DNS cross-check only goes from VinylDNS to DNS; records that exist only in DNS are found by `plan_sync_zone`.
