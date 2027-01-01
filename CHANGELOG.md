# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.0] - 2027-01-01

An HTTP transport, so one server can serve a team with each user's own VinylDNS keys,
with per-user isolation, in-process TLS, limits and a DNS outbound address policy.

### Added
- Streamable HTTP transport (task 22), turned on with `VINYLDNS_MCP_TRANSPORT=http`.
  See [docs/HTTP.md](docs/HTTP.md). Many MCP clients share one server, and each sends its
  own VinylDNS keys in `X-VinylDNS-Access-Key` and `X-VinylDNS-Secret-Key`, so VinylDNS
  enforces each user's own permissions. The server holds no credential of its own.
  - Listens on `127.0.0.1:8765` by default. Any other address needs TLS
    (`VINYLDNS_MCP_HTTP_TLS_CERT`/`_TLS_KEY`, TLS 1.2+, HTTP/2 and HTTP/1.1) and a list of
    accepted host names. Requests with an unknown `Host` or any `Origin` not listed are
    refused.
  - Keys are checked with VinylDNS once and then trusted for 60 s (configurable). Failed
    attempts are slowed per access key and limited per client address; every failure gets
    the same 401. An authentication failure from VinylDNS later (a 401, or the 403 of a
    locked account) stops trusting the keys at once; permission denials do not.
  - Each session and each planned change belongs to the user who made it; to anyone else it
    does not exist. A session's plans are dropped when it ends.
  - Limits: 20 requests/s per user, 100 sessions (10 per user), 8 tool calls at once per
    user (64 in total), fewer for the DNS check and `wait_for_change` tools, 1 MiB bodies,
    1024 connections (64 per client address), and idle connections close after 60 s (or
    after 5 minutes without progress, for clients that stop reading).
  - `GET /healthz` (liveness) and `GET /healthz?ready` (VinylDNS reachable).
  - The DNS check tools use the outbound address policy, and callers cannot name their own
    nameservers unless `VINYLDNS_MCP_HTTP_DNS_CALLER_TARGETS=true`. Refusals are marked
    `refused_by_policy`.
  - Audit log lines (`vinyldns_mcp::audit`) for each tool call and each failed key check.
    Over HTTP, `rmcp=warn` is added to the log filter unless it names `rmcp`, because the
    MCP library logs raw session IDs and messages at lower levels.
  - With `elicit` confirmation the server does not offer protocol version 2026-07-28, which
    has no elicitation. `token` confirmation with writes refuses to start unless
    `VINYLDNS_MCP_HTTP_ALLOW_TOKEN_CONFIRMATION=unsafe`.
  - Core dumps are disabled, and on Linux the process is marked non-dumpable. SIGTERM and
    Ctrl-C drain requests for up to 10 s.
- `VINYLDNS_MCP_DNS_ALLOWED_NETS`: address ranges the DNS check tools may query (enforced
  over HTTP).
- `tests/http.rs` (the transport end to end on a loopback port) and
  `scripts/smoke_test_http.py` (live, two quickstart users, DNS targets, TLS), now part of
  the smoke workflow.

### Changed
- Release workflow: one macOS runner builds both macOS archives, and a release is published
  without them when no macOS runner is available. Re-running the failed job adds them
  later. See [docs/RELEASING.md](docs/RELEASING.md).
- Unknown `VINYLDNS_MCP_HTTP_*` variables, and HTTP settings on a stdio server, are now
  startup errors.
- The hint for a 401 from VinylDNS also names the HTTP key headers.
- Groundwork for the HTTP transport. stdio behaves exactly as before.
  - Every planned change now has an owner. Only its owner can list, confirm or discard it;
    to anyone else it does not exist. stdio has one owner and keeps its limit of 100 plans.
    The HTTP transport limits plans to 20 per owner (a user in one session) and 1000 in
    total.
  - The request signer keeps the secret key, and the signing keys and HMAC states derived
    from it, in memory that is wiped when dropped. This matters for per-request keys on a
    shared server; on stdio the configuration still holds the key for the whole run.
  - The VinylDNS client can sign with a caller's own keys, can refuse redirects, and can be
    created without credentials (it then sends nothing).
  - The DNS check tools send queries only to addresses an outbound address policy has
    admitted, enforced by the type system. stdio admits everything, as before. The HTTP
    transport refuses loopback, link-local, cloud metadata, multicast, reserved and its
    own addresses (also in IPv4-mapped, NAT64 and 6to4 form), allows only port 53, and turns
    off caller-supplied nameservers by default. Operator allow rules can widen this; only
    a rule inside a denied range (such as `127.0.0.1/32:19001`) re-opens it. A refused
    address shows up as `refused_by_policy`, and no packet is sent to it.

## [0.3.0] - 2026-12-22

Zone names instead of IDs, `wait_for_change`, a tool allowlist and local write policy,
forward/reverse and delegation checks, and live smoke tests and `cargo deny` in CI.

### Added
- Zone names work wherever a tool takes `zone_id` (`example.com` or `example.com.`). They are
  looked up with `GET /zones/name/{name}`, and plans store the resolved zone ID.
- `wait_for_change` tool (read-only). It waits for a record set change, a batch change, a zone
  change (connect, update, sync, ACL rule) or a zone delete, with backoff from 0.5 s to 5 s and
  a timeout (default 30 s, max 300 s). The result includes an `outcome` (applied, failed,
  partially_applied, not_applied, needs_action). On timeout it returns the latest state with
  `done: false`. It retries transient errors (network, 5xx, 429; gives up after 3 in a row)
  and sends progress notifications when the client provides a progress token.
  `confirm_change` points to it in its follow-up hints.
- `VINYLDNS_MCP_TOOLS`: registers only the listed tools and groups (`all`, `read`, `write`,
  `admin`, `dns`, `wait`). It can only narrow the tool set. Unknown names, and write or admin
  tools that the settings leave off, stop startup. `plan_*` tools bring `confirm_change`,
  `discard_pending_change` and `list_pending_changes` with them.
- `VINYLDNS_MCP_POLICY_FILE`: a TOML write policy with writable and read-only zones, allowed
  record types, TTL bounds and a maximum batch size, on top of VinylDNS permissions. It is
  checked when a plan is made and again before it is applied, and all plan tools and admin
  tools are covered. Batch changes are matched to the zone VinylDNS would use, including
  classless IPv4 and IPv6 reverse zones. Zone lookup failures refuse the plan. The server's
  instructions summarize the active policy. See `docs/POLICY.md`.
- `check_forward_reverse` tool (read-only, `dns` group). In a forward zone it checks that
  each A and AAAA address has a PTR naming the host; in a reverse zone (including RFC 2317
  classless zones) that each PTR target resolves back to the address. It reads VinylDNS
  first, using the reverse zone VinylDNS would pick, and falls back to live DNS for names
  outside VinylDNS, in zones the user can't read, or delegated by NS records to other
  servers, saying why. It follows RFC 2317 CNAMEs. A call is limited to 60 seconds.
  Statuses: `ok`, `missing_ptr`, `ptr_mismatch`, `ptr_dangling`, `error`, and the notes
  `ptr_names_other_host` (shared address), `target_is_cname` and `ok_via_wildcard`
  (task 32).
- `check_delegations` tool (read-only, `dns` group). For a zone and the subzones it
  delegates, it sends each nameserver address a non-recursive SOA query and reports lame,
  unreachable and address-less nameservers, SOA serials that differ (RFC 1982), NS sets that
  differ between the parent zone, VinylDNS and the zone's own servers, and missing or wrong
  glue. `nameserver_addresses` maps private nameserver names to addresses. A call, including
  the parent lookup, is limited to 60 seconds (task 33).
- `scripts/smoke_test_fwdrev.py`: live test for both tools on the quickstart's forward,
  reverse and classless reverse zones.
- CI: the live smoke tests (records, DNS cross-check, admin, policy) run against the VinylDNS
  0.20.2 quickstart in Docker on every pull request (`smoke.yml`, `scripts/quickstart_up.sh`,
  images pinned by digest). The script works around a JDK crash in the API image on
  cgroup v2 hosts.
- CI: `cargo deny` checks advisories, licenses, bans and sources on every pull request and
  daily (`deps.yml`, `deny.toml`). Dependabot opens weekly cargo and GitHub Actions updates.

### Security
- Updated dependencies to fix RustSec advisories found by the new `cargo deny` check:
  - `rustls` 0.23.45 → 0.23.49: RUSTSEC-2026-0346, -0347, -0348 and -0349;
  - `rustls-webpki` 0.103.15 → 0.103.17: RUSTSEC-2026-0382;
  - `webpki-root-certs` 1.0.9 → 1.0.12: RUSTSEC-2026-0383;
  - `rmcp` 3.5.0 → 3.16.0: RUSTSEC-2026-0457, -0461 and -0462, which affect its HTTP
    transports and OAuth client, not used by this server;
  - `serde_json` 1.0.151 → 1.0.157: RUSTSEC-2026-0649, -0650 and -0659;
  - `url` 2.5.8 → 2.5.9: RUSTSEC-2026-0592;
  - `tokio` 1.53.2 → 1.54.2: RUSTSEC-2026-0386 (unsoundness);
  - `ctutils` 0.4.2 → 0.4.9: RUSTSEC-2026-0385.

  All updates stay within Rust 1.89-compatible versions.
- Removed the `chrono` dependency (unmaintained, RUSTSEC-2026-0543). The request signer
  formats its UTC timestamp itself, and `rmcp` is built without its default features, which
  pulled `chrono` in. `deny.toml` has no ignores (task 52).
- `plan_update_record_set` and `plan_delete_record_set` refuse a record set that does not
  belong to the given zone. VinylDNS 0.20.2 deletes a record set by ID and authorizes the
  delete against the zone in the URL, so a record set in another zone could be deleted.
  `plan_delete_record_set` also refuses a reply without a record set, instead of planning a
  delete of nothing.

### Fixed
- RFC 2317 classless zone names (`192/30.2.0.192.in-addr.arpa.`) given as `zone_id`, or to
  `get_zone` as `zone_name`, failed with HTTP 401: the `/` can't be sent through
  `GET /zones/name/{name}`. These names are now looked up through the zone list.
- `confirm_change` with clients on MCP protocol 2026-07-28 or later. From `rmcp` 3.16 a server
  can no longer send the client requests (such as the elicitation confirmation) on these
  protocol versions. In `auto` mode the server now relies on the client's tool-call approval,
  as for clients without elicitation; in `elicit` mode it refuses and explains why. Nothing is
  applied in either refusal case. Answering with `InputRequiredResult` instead is task 53.

### Changed
- End-to-end test fixtures use UUID zone IDs, since non-UUID values are now treated as names.
- Twin review of the zone-name and `wait_for_change` work (see `CLAUDE.md`):
  - zone work is now followed through the zone change (`zone_change`) instead of the zone's
    status (`zone_active` was removed before release: an update never sets Syncing, and a
    failed sync puts the zone back to Active);
  - the default wait was shortened from 60 s to 30 s, to stay under common client timeouts;
  - an unknown zone name now says it doesn't exist (the name lookup has no access check).

### Added (process)
- `CLAUDE.md`: working agreement, including the twin review required for all work.

### Added (docs)
- Design for the streamable HTTP transport (task 22, planned for v0.4.0) in
  `docs/design/http-transport/`, with the record of its adversarial review.

## [0.2.0] - 2026-10-08

First release with prebuilt binaries.

### Added
- Release workflow (`.github/workflows/release.yml`): on a `vX.Y.Z` tag (or a manual
  run), checks that the tag matches `Cargo.toml` and `CHANGELOG.md`, runs the tests,
  builds Linux x86_64 (static musl), Linux ARM64, macOS ARM64 and x86_64, and Windows
  x86_64 binaries, then publishes them with `SHA256SUMS.txt`, release notes from
  the changelog, and build provenance attestations (public repositories).
- `scripts/changelog_section.py` (with tests) to extract a version's release notes.
- `--help` / `-h` flag summarising the configuration variables; unknown arguments
  now exit with status 2.
- CI: runs the changelog script tests and lints the workflows with actionlint.
- Documentation: `docs/RELEASING.md`, and prebuilt-binary install steps in the README.
- Admin tools behind the new `VINYLDNS_MCP_ENABLE_ADMIN` setting (which also needs writes):
  `plan_approve_batch_change` and `plan_reject_batch_change` (support/super users),
  `plan_connect_zone`, `plan_update_zone`, `plan_sync_zone`, `plan_delete_zone`,
  `plan_add_zone_acl_rule` and `plan_delete_zone_acl_rule`. All use plan → `confirm_change`.
  - Zone updates carry over every field you do not change (connections, ACL rules, backend,
    schedule), because VinylDNS clears omitted fields.
  - Zone deletion requires the zone name to be typed again, and its preview says the
    records stay on the DNS server.
  - TSIG keys are redacted from all previews.
  - ACL rule removal sends the exact stored rule.
- Read tools `list_deleted_zones` and `list_backend_ids`.
- `check_connection` reports whether admin tools are enabled.
- `scripts/smoke_test_admin.py`: live test of the admin tools against the VinylDNS quickstart.
- DNS cross-check tools `check_record_set_dns` and `check_zone_dns` (read-only). They query the
  zone's authoritative nameservers directly and report, per record set and nameserver:
  `in_sync`, `ttl_mismatch`, `mismatch` (with the differing values), `missing_in_dns` or `error`.
  They also note nameservers that disagree, changes still in progress, and non-authoritative
  answers. Nameservers come from a parameter, from `VINYLDNS_MCP_DNS_NAMESERVERS`, or from
  the zone's NS records (IPv4 preferred). UDP with TCP fallback; `VINYLDNS_MCP_DNS_TIMEOUT_SECS`.
- `scripts/smoke_test_dns.py`: live DNS cross-check test, including real drift made with nsupdate.

### Changed
- Minimum supported Rust version is now 1.89 (required by `uuid` 1.27). 0.1.0 stated
  1.88 by mistake; the CI MSRV job caught it.
- Clearer hint for HTTP 403: VinylDNS also uses it for actions that aren't allowed right
  now (e.g. syncing a zone shortly after the last sync), not only for missing permissions.
- End-to-end test helpers moved to `tests/common/`.
- Release workflow: a manual run (Actions → Release → Run workflow) from `main` with a new
  tag name now creates the tag itself, once every build has passed, so releasing needs no
  local git. Tag names are validated, and existing tags are rebuilt as before.
- GitHub Actions updated to Node 24 versions (`checkout@v7`, `upload-artifact@v7`,
  `download-artifact@v8`, `attest-build-provenance@v4`).

## [0.1.0] - 2026-10-04

### Added
- MCP server over stdio, built on the official `rmcp` 3.5 SDK.
- AWS SigV4 request signing compatible with VinylDNS's `Aws4Authenticator`, verified
  against the AWS test vector, an independent Python port of the server
  algorithm, and a live VinylDNS 0.20.2 instance.
- 15 read tools: connection check, zones, zone changes, record sets (per zone and
  global search), record set changes, batch changes, groups, group members, users.
- Write workflow (opt-in with `VINYLDNS_MCP_ENABLE_WRITES`): `plan_create_record_set`,
  `plan_update_record_set`, `plan_delete_record_set`, `plan_batch_change`,
  `plan_cancel_batch_change`, `confirm_change`, `list_pending_changes`,
  `discard_pending_change`.
- Human confirmation through MCP elicitation, with `auto` / `elicit` / `token` modes.
- Single-use plan tokens with a configurable TTL and a limit on outstanding plans.
- Input validation (record types, TTL, the fields each record type needs, single-record
  CNAMEs) and warnings for conflicting record sets and shared zones without an owner group.
- Updates keep fields you don't change, including `ownerGroupId`.
- MCP tool annotations (read-only, destructive, open-world hints).
- Unit tests, end-to-end MCP tests with a mocked VinylDNS, and a live smoke-test script.
- Documentation: README, configuration, tools, security model, development guide.

[Unreleased]: https://github.com/forenxics/vinyldns-mcp/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/forenxics/vinyldns-mcp/releases/tag/v0.4.0
[0.3.0]: https://github.com/forenxics/vinyldns-mcp/releases/tag/v0.3.0
[0.2.0]: https://github.com/forenxics/vinyldns-mcp/releases/tag/v0.2.0
[0.1.0]: https://github.com/forenxics/vinyldns-mcp/releases/tag/v0.1.0
