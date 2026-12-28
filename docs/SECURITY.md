# Security model

DNS mistakes take effect immediately and can cause outages, so this server is
built around one rule: **an AI assistant cannot change DNS without the human
seeing exactly what will change and approving it.**

## Layers of protection

1. **VinylDNS authorization still applies.** The server makes ordinary signed
   API calls with *your* credentials. It cannot do anything your VinylDNS user
   cannot do. Zone ACLs, shared-zone ownership, manual review of batch changes,
   and the audit trail all apply as usual.
2. **Read-only by default, with tiers.** Without `VINYLDNS_MCP_ENABLE_WRITES=true`,
   the write tools are not registered, so the model cannot call them at all.
   Zone management and batch review are a separate tier behind
   `VINYLDNS_MCP_ENABLE_ADMIN=true`.
3. **No single tool call changes DNS.** `plan_*` tools only build a preview.
   Only `confirm_change` makes a write call, and it needs a token from a
   previous plan.
4. **Single-use, short-lived tokens.** Tokens are random UUIDv4 values, kept
   only in the server's memory, valid for 10 minutes by default, and removed
   when used. At most 100 plans can be outstanding at once.
5. **Human confirmation.** With elicitation support, the server itself asks the
   user to confirm, through a client dialog the model cannot answer. Without
   it, the confirmation is the client's own approval prompt for
   `confirm_change`, which is annotated `destructiveHint: true`.
6. **Safer updates.** `plan_update_record_set` starts from the current record
   set, so leaving a field out keeps its current value. In particular, it
   avoids a VinylDNS behavior where an update without `ownerGroupId` removes
   the record's owner group. `plan_update_zone` does the same for zones,
   where VinylDNS would otherwise clear the connection, ACL rules and backend
   of a zone if they were missing from an update.
7. **Narrower tools and a local write policy.** `VINYLDNS_MCP_TOOLS` registers
   only the tools an agent needs, and `VINYLDNS_MCP_POLICY_FILE` limits writes
   to chosen zones, record types, TTLs and batch sizes, on top of VinylDNS's
   permissions. The policy is checked when a plan is made and again before it
   is applied. See [POLICY.md](POLICY.md).
8. **Record sets must belong to the zone given.** Update and delete plans
   refuse a record set whose `zoneId` is not the zone in the request. VinylDNS
   0.20.2 looks up the record set for a delete by ID alone and authorizes the
   delete against the zone in the URL. So without this check, a record set in
   a zone you can't change could be deleted through a zone you can (verified
   live on the quickstart).
9. **Guards on the most destructive actions.** `plan_delete_zone` requires the
   zone's name to be typed again, and its preview states that the zone will
   be abandoned. ACL rule removal resolves the exact stored rule, so the model
   cannot remove a different rule by accident.

## Shared server (HTTP transport)

With `VINYLDNS_MCP_TRANSPORT=http`, one server serves many users. The layers
above still apply to each user, and these are added (details in
[HTTP.md](HTTP.md)):

10. **No server identity.** The server holds no VinylDNS keys. Every request
    carries the caller's keys, which VinylDNS checks; the server signs each
    VinylDNS call with them, and never sends the secret itself. A user can
    do through the server only what they could do with their own keys.
11. **Isolation between users.** Sessions and plans belong to the keys that
    created them. Another user's session ID behaves exactly like an unknown
    one (404), so session IDs cannot be probed. Plans cannot be seen,
    confirmed or discarded from another session or by another user.
12. **One answer for every authentication failure.** Missing, malformed,
    rejected and locked-account credentials all get the same 401 body, so an
    attacker learns nothing about which keys exist. Revoked keys stop
    working at the next tool call that VinylDNS rejects, and at the latest
    when the keys cache expires (60 s by default).
13. **Transport safety.** TLS 1.2 or 1.3 is required off loopback, along with
    an explicit list of accepted Host values. A browser `Origin` is refused
    unless listed, which blocks DNS rebinding against a loopback server.
    Settings with typos or impossible combinations stop the server at
    startup.
14. **Limits for every shared resource.** Body size, sessions, request rate,
    planned changes, concurrent tool calls, connections per client address,
    idle connections, and failed key checks per key and per address are all
    capped, so one user or an unauthenticated client cannot take the server
    over.
15. **DNS queries cannot be aimed.** The DNS tools refuse loopback,
    link-local, cloud metadata, the server's own addresses and every port
    but 53. Callers cannot choose nameservers unless the operator allows it,
    and even then cannot reach private ranges.
16. **Elicit pins the protocol.** With `elicit`, the server offers only MCP
    protocols that have confirmation dialogs. `token` confirmation needs an
    explicit `unsafe` opt-in.
17. **Secrets stay out of memory dumps and logs.** Secrets are zeroized
    after use, and the keys cache stores only a keyed hash of each pair.
    Core dumps and, on Linux, ptrace attach are disabled. Audit lines carry
    the access key, a session hash and the client address, never a secret or
    a session ID.

**Not protected against on a shared server:**

- The operator. Whoever runs the server sees every user's secret on each
  request.
- A client sending keys over plain HTTP to a loopback server through a local
  proxy that you did not list in `TRUSTED_PROXIES`.

## Recommendations

- **Never auto-approve `confirm_change`** in your MCP client. Auto-approving
  read tools (`readOnlyHint: true`) is fine.
- Prefer `VINYLDNS_MCP_CONFIRMATION=elicit` when your client supports
  elicitation and uses an MCP protocol before 2026-07-28. On 2026-07-28 or
  later a server may not send the client requests, so `elicit` refuses every
  change (support is planned as task 53).
- Use a dedicated VinylDNS user with the smallest set of zone access it needs.
- Keep `VINYLDNS_SECRET_KEY` out of shared config files. Most MCP clients
  accept environment variables, or a wrapper script that reads the key from
  your OS keychain.
- Use `https://` for the API URL.
- On a shared server, use `VINYLDNS_MCP_CONFIRMATION=elicit`, list your users'
  keys in `VINYLDNS_MCP_HTTP_ALLOWED_ACCESS_KEYS`, and keep
  `VINYLDNS_MCP_HTTP_DNS_CALLER_TARGETS` off unless users need it.

## What the server does not protect against

- A user who approves a change without reading the preview.
- A compromised MCP client: anything that controls the client can also answer
  its dialogs.
- Prompt injection that convinces the *user* to approve something. Previews
  show the exact request body so the user can check it.

## DNS cross-check

`check_record_set_dns`, `check_zone_dns`, `check_forward_reverse` and
`check_delegations` are read-only. They send plain DNS queries (no
credentials) for the names in a zone to its nameservers, or to the servers you
name. Those servers therefore see which names were looked up.
`check_forward_reverse` also uses the system resolver for names outside
VinylDNS, and `check_delegations` asks the parent zone's nameservers about the
zone.

## Secrets handling

- The secret key is only used locally to compute HMAC signatures. It is never
  sent over the network.
- `Config` and `Signer` redact the secret in debug output. Logs go to stderr
  and never include credentials.
- TSIG keys given to `plan_connect_zone` are sent only to VinylDNS, which
  encrypts them on receipt. They are replaced with `<redacted>` in every
  preview and confirmation dialog. Encrypted keys that VinylDNS returns for
  existing zones are also redacted. Prefer `backend_id` over explicit keys,
  so secrets don't have to pass through the conversation at all.

## Dependencies

CI runs `cargo deny` on every pull request and daily. It fails on RustSec
advisories, licenses outside the allowed list, and crates from anywhere other
than crates.io (see `deny.toml` and [DEVELOPMENT.md](DEVELOPMENT.md)).
Dependabot proposes updates weekly.

## Reporting vulnerabilities

Please report security issues privately to the repository owner rather than in
a public issue.
