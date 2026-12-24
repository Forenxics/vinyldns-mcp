# Tool reference

All tools return JSON text. Failures (validation errors, VinylDNS 4xx/5xx
responses, transport errors) come back as **tool errors**: the model sees the
VinylDNS message, plus a hint for common status codes, so it can correct
itself. Parameters use `snake_case`. IDs are VinylDNS UUIDs.

**Zone names work wherever a tool takes `zone_id`.** A UUID is used as is;
anything else is treated as a zone name (`example.com` or `example.com.`) and
looked up with `GET /zones/name/{name}`. That costs one extra API call. Plans
always store the resolved UUID. An unknown name is a tool error that suggests
`list_zones`. Record set, change and batch change IDs must still be UUIDs.

Which tools exist depends on `VINYLDNS_MCP_ENABLE_WRITES`,
`VINYLDNS_MCP_ENABLE_ADMIN` and the allowlist `VINYLDNS_MCP_TOOLS`. When a write
policy is set (`VINYLDNS_MCP_POLICY_FILE`), plans that break it fail with a
`policy:` error. See [POLICY.md](POLICY.md).

Each tool carries MCP annotations (`readOnlyHint`, `destructiveHint`,
`openWorldHint`), so clients can treat read and write tools differently, for
example by auto-approving reads only.

## Read tools (always available)

| Tool | Parameters | VinylDNS endpoint |
|---|---|---|
| `check_connection` | – | `GET /status` plus an authenticated probe (`GET /groups?maxItems=1`); also reports whether writes and admin tools are enabled |
| `list_zones` | `name_filter?`, `start_from?`, `max_items?`, `search_by_admin_group?`, `ignore_access?`, `include_reverse?` | `GET /zones` |
| `get_zone` | `zone_id` **or** `zone_name` | `GET /zones/{id}` or `GET /zones/name/{name}` |
| `list_zone_changes` | `zone_id`, `start_from?`, `max_items?` | `GET /zones/{id}/changes` |
| `list_record_sets` | `zone_id`, `name_filter?`, `type_filter?`, `owner_group_filter?`, `start_from?`, `max_items?`, `name_sort?` | `GET /zones/{id}/recordsets` |
| `search_record_sets` | `name_filter`, `type_filter?`, `owner_group_filter?`, `start_from?`, `max_items?` | `GET /recordsets` |
| `get_record_set` | `zone_id`, `record_set_id` | `GET /zones/{id}/recordsets/{rsId}` |
| `get_record_set_change` | `zone_id`, `record_set_id`, `change_id` | `GET /zones/{id}/recordsets/{rsId}/changes/{changeId}` |
| `list_record_set_changes` | `zone_id`, `start_from?`, `max_items?` | `GET /zones/{id}/recordsetchanges` |
| `list_batch_changes` | `approval_status?`, `user_name?`, `date_time_range_start?`, `date_time_range_end?`, `ignore_access?`, `start_from?`, `max_items?` | `GET /zones/batchrecordchanges` |
| `get_batch_change` | `id` | `GET /zones/batchrecordchanges/{id}` |
| `list_groups` | `name_filter?`, `ignore_access?`, `start_from?`, `max_items?` | `GET /groups` |
| `get_group` | `id` | `GET /groups/{id}` |
| `list_group_members` | `group_id`, `start_from?`, `max_items?` | `GET /groups/{id}/members` |
| `get_user` | `user` (ID or user name) | `GET /users/{id}` |
| `wait_for_change` | `kind`, then by kind: `zone_id`, `record_set_id`, `change_id` or `batch_change_id`; `timeout_seconds?` (default 60, max 300) | Polls the change; see below |

Pagination: list responses include `nextId` when there are more results. Pass
it back as `start_from`.

## Write tools (only when `VINYLDNS_MCP_ENABLE_WRITES=true`)

`plan_*` tools never change anything. Each one returns:

```json
{
  "status": "pending_confirmation",
  "token": "1f0c…",
  "summary": "Create A www.example.com. (ttl 300) with 1 record(s)",
  "expires_in_seconds": 600,
  "preview": { "...": "request body, current state, diff, warnings" },
  "next_step": "Show this preview to the user. Only if they approve, call confirm_change…"
}
```

| Tool | Parameters | Checks done before returning a plan |
|---|---|---|
| `plan_create_record_set` | `zone_id`, `name`, `record_type`, `ttl`, `records[]`, `owner_group_id?` | Record type supported (SOA rejected); TTL ≥ 30; the fields each record type needs; one record per CNAME; zone exists; warns if a record set with the same name and type already exists, or if a shared zone has no owner group |
| `plan_update_record_set` | `zone_id`, `record_set_id`, `ttl?`, `records?`, `owner_group_id?` | Fetches the current record set and checks it belongs to `zone_id`; fields you omit, **including `ownerGroupId`**, are carried over; refuses no-op updates; returns `before`/`after` |
| `plan_delete_record_set` | `zone_id`, `record_set_id` | Fetches the record set, checks it belongs to `zone_id`, and shows it in full under `will_delete` |
| `plan_batch_change` | `changes[]` (`change_type`: `Add` or `DeleteRecordSet`, `input_name`, `record_type`, `ttl?`, `record?`), `comments?`, `owner_group_id?`, `scheduled_time?`, `allow_manual_review?` (default `true`) | Each `Add` has a valid `record`; TTLs; renders a readable change list. VinylDNS does the full validation when the batch is submitted. |
| `plan_cancel_batch_change` | `id` | Batch change exists and is in `PendingReview` |
| `confirm_change` | `token` | See below |
| `list_pending_changes` | – | Lists plans that have not expired |
| `discard_pending_change` | `token` | – |

## DNS cross-check (read-only, always available)

These tools compare what VinylDNS *thinks* is in a zone with what DNS
actually serves. Queries go **directly to the authoritative nameservers**: they
are non-recursive and not cached, over UDP with a TCP retry when an answer is
truncated.

| Tool | Parameters | What it does |
|---|---|---|
| `check_record_set_dns` | `zone_id`, `record_set_id`, `nameservers?` | Checks one record set on each nameserver |
| `check_zone_dns` | `zone_id`, `nameservers?`, `name_filter?`, `type_filter?`, `max_record_sets?` (default 200, max 1000), `include_in_sync?` | Checks every record set in the zone, eight at a time. Returns counts per status, full details for up to 50 problems (then names only), and whether the list was cut off. |
| `check_forward_reverse` | see below | Checks that A/AAAA records and PTR records agree, in either direction |
| `check_delegations` | see below | Checks the zone's and its subzones' nameservers for lame delegations, serial differences and NS set differences |

**Which nameservers `check_record_set_dns` and `check_zone_dns` query:**
1. the `nameservers` parameter (`ip`, `ip:port`, `[v6]:port` or `host[:port]`);
2. otherwise `VINYLDNS_MCP_DNS_NAMESERVERS`;
3. otherwise the zone's own NS records, looked up with the system resolver (up to
   4 servers, IPv4 preferred).

**Status per record set** (the worst result across nameservers):

| Status | Meaning |
|---|---|
| `in_sync` | Same records (and the same TTL, for authoritative answers) |
| `ttl_mismatch` | Same records, different TTL |
| `mismatch` | The records differ: `only_in_vinyldns` and `only_in_dns` list the differences |
| `missing_in_dns` | DNS returns nothing for the name and type (NXDOMAIN or no data) |
| `error` | The nameserver timed out, refused, or failed |
| `skipped` | SOA (its serial changes on every update) or a type the check does not support |

Notes are added when nameservers disagree with each other (e.g. a lagging
secondary), when VinylDNS has a change in progress for the record set, or when
an answer lacks the authoritative flag. That last case usually means a cache,
a forwarder, or a network that intercepts DNS; TTLs are then not compared.

**Limits:** the check goes one way, from VinylDNS to DNS. Records that exist only
in DNS are not found; `plan_sync_zone` pulls those into VinylDNS. Values are
compared in canonical form: lower-cased names with a trailing dot, canonical
IPv6, TXT strings joined, hex digests lower-cased.

**Refused targets (HTTP transport only).** On a shared server the DNS tools
may only query some addresses; see [HTTP.md](HTTP.md#dns-checks-on-a-shared-server).
A refused target is never sent a packet, and every refusal is marked
`refused_by_policy`:

- naming nameservers when callers may not (or naming more than 10) fails the
  whole call with a tool error that starts `refused_by_policy:`;
- a single refused nameserver shows `"status": "refused_by_policy"` in its
  `nameservers` entry (`check_record_set_dns`, `check_zone_dns`), or
  `"issue": "refused_by_policy"` (`check_delegations`), and the other
  nameservers are still checked.

Over stdio nothing is refused.

### `check_forward_reverse`

| Parameters | `zone_id`, `name_filter?`, `max_record_sets?` (default 200, max 1000), `include_ok?` |
|---|---|

Checks that forward and reverse records agree. The zone decides the direction:

- **forward zone:** for each A and AAAA address, is there a PTR for the address,
  and does it name this host?
- **reverse zone** (`in-addr.arpa.` or `ip6.arpa.`, including RFC 2317 classless
  zones such as `0/25.2.0.192.in-addr.arpa.`): for each PTR, does the name it
  points to resolve back to the address?

Each side is read from **VinylDNS first**: the reverse zone that VinylDNS would
use for the address (a matching classless zone, then /24, /16 and /8; for IPv6,
the longest matching zone), or the forward zone of the target name. Classless
zones are found among the first 100 zones below the /24; IPv6 reverse zones from
one listing of up to 1000 `ip6.arpa` zones (beyond that, one lookup per
candidate name). A name that
no VinylDNS zone holds, or a zone you cannot read, is looked up in **live DNS**
instead, and the item says why (`reason`). So is a name that the VinylDNS zone
delegates to other nameservers with an NS record set below its apex. Otherwise a
zone in VinylDNS is final: a name missing there is not looked up again in DNS.
RFC 2317 CNAMEs from a /24 zone into a classless zone are followed (`via_cname`).
Live DNS is found by walking up from the name with NS queries through the
system resolver; each step is cached for the call, but the first IPv6 address
in a network can take about 20 queries. Nameservers that don't answer are not
asked again in the same call.

| Status | Kind | Meaning |
|---|---|---|
| `ok` | – | The PTR names the host (forward), or the target resolves to the address (reverse) |
| `missing_ptr` | problem | The address has no PTR |
| `ptr_mismatch` | problem | The PTR names other hosts, none of which resolve to the address (forward), or the target resolves only to other addresses (reverse) |
| `ptr_dangling` | problem | The PTR target does not resolve at all |
| `error` | problem | A lookup failed; `error` says why |
| `ptr_names_other_host` | note | The address is shared: its PTR names another host that also resolves to it. This is normal for shared addresses |
| `target_is_cname` | note | The PTR target is a CNAME, which RFC 2181 advises against |
| `ok_via_wildcard` | note | The target resolves to the address only through a wildcard record (RFC 4592: at the closest existing ancestor; in zones too large to index, about 2000 record sets, only one level up) |

`target_is_cname` and `ok_via_wildcard` come only from VinylDNS data: the system
resolver follows CNAMEs and wildcards without saying so.

The result has `checked` (record sets read), `counts` per status (one item per
address, or per PTR target), up to 50 `problems` and 50 `notes` in full (the rest
as `more_problems` and `more_notes`), and the `ok` items when `include_ok` is
true. `skipped` lists names that are not a single address and wildcard names
(`*.…`), which no PTR can name. The call stops after 60 seconds: addresses not
checked by then are listed in `unchecked`, and `truncated` is true.

### `check_delegations`

| Parameters | `zone_id`, `include_subzones?` (default true), `max_delegations?` (default 20, max 200), `nameserver_addresses?` |
|---|---|

Looks for lame and broken delegations: the zone itself and, by default, every
subzone that its NS record sets delegate. Every address of every nameserver gets
a non-recursive SOA query for the delegated name.

The NS sets come from up to four sources, and differences between them are
reported:

| Source | Where it comes from |
|---|---|
| `vinyldns` | The NS record set in VinylDNS (the zone apex, or the subzone's NS record set) |
| `parent` | Live DNS: the parent zone's nameservers, asked for the zone's NS records (apex only). Their glue is checked too |
| `vinyldns_parent` | The parent zone's NS record set, when the parent zone is also in VinylDNS (apex only) |
| `child` | The zone's own NS records, from its first authoritative nameserver. Hosts that only this source lists are probed too |

| Issue | Meaning |
|---|---|
| `lame` | The server answered, but not as an authority for the name: it refused, answered NXDOMAIN or another error, sent a referral (to the name itself or upward), or answered without the AA flag |
| `unreachable` | No answer (timeout, network or host unreachable, connection refused) |
| `no_address` | The nameserver's host name has no A or AAAA record |
| `serial_inconsistent` | The servers report different SOA serials. The reference is the most common serial; each other server is `behind`, `ahead` or `incomparable` (RFC 1982) |
| `ns_mismatch` | The NS sets differ between sources; `missing_from` lists the hosts each source lacks |
| `missing_glue` | A subzone's nameserver is inside the subzone, but the zone has no A or AAAA record for it |
| `glue_mismatch` | The parent's glue for a nameserver inside the zone holds addresses (`stale_glue`) that the nameserver no longer has. Glue for only one address family is not reported: it is common, and referrals may drop it to fit |
| `not_delegated` | The parent says the zone does not exist, or has no NS records for it |
| `parent_unchecked` | The parent zone or its nameservers could not be reached |
| `error` | Reading VinylDNS failed |

Nameserver host names are resolved with the system resolver (glue is used when
they don't resolve). For private or split-horizon nameservers, map their names
with `nameserver_addresses`, e.g. `{"ns1.example.com.": ["10.0.0.53", "10.0.0.54:5353"]}`.
`VINYLDNS_MCP_DNS_NAMESERVERS` is not used here: this tool checks the
delegation's own servers. If no IPv6 nameserver address answers a probe during
the call, IPv6 failures are folded into one note, because the host running the
server probably has no IPv6 route. Up to four delegations are checked at a time.
The whole call, including the parent lookup, stops after 60 seconds:
delegations not checked by then are listed in `notes` and `truncated` is true.
If the budget runs out before the delegations are even collected (an
unreachable parent zone), the call fails and says so.

## Admin tools (only when `VINYLDNS_MCP_ENABLE_ADMIN=true`)

Zone management and batch review. They use the same plan → `confirm_change`
flow as the record tools. VinylDNS still enforces who may do what: zone
changes need membership of the zone's admin group, and batch review needs a
support or super user.

| Tool | Parameters | Checks done before returning a plan |
|---|---|---|
| `plan_approve_batch_change` | `id`, `review_comment?` | Batch change is in `PendingReview`; preview lists every change with its status and validation errors; warns about scheduled batches |
| `plan_reject_batch_change` | `id`, `review_comment?` | Batch change is in `PendingReview` |
| `plan_connect_zone` | `name`, `email`, `admin_group_id`, `backend_id?`, `shared?`, `connection?`, `transfer_connection?` (each `{key_name, key, primary_server, algorithm?}`) | Zone not already connected; admin group exists; `backend_id` is configured; email format. The TSIG `key` is **redacted** in the preview. |
| `plan_update_zone` | `zone_id`, `email?`, `admin_group_id?`, `shared?`, `backend_id?`, `recurrence_schedule?` (empty string clears it) | Fetches the zone and carries over **all** fields you do not change (connections, ACL rules, backend, schedule), because VinylDNS clears omitted fields. Before/after diff; refuses no-op updates. |
| `plan_sync_zone` | `zone_id` | Shows current status and last sync; warns if the zone is not Active. VinylDNS refuses syncs shortly after the previous one. |
| `plan_delete_zone` | `zone_id`, `confirm_zone_name` | `confirm_zone_name` must match the zone's name (case and trailing dot ignored); shows the record set count. **Deleting abandons the zone: VinylDNS stops managing it, but the records stay on the DNS server.** |
| `plan_add_zone_acl_rule` | `zone_id`, `access_level` (`NoAccess`, `Read`, `Write`, `Delete`), `user_id?` **or** `group_id?`, `record_mask?` (regex), `record_types?`, `description?` | Not both user and group; record types are valid; no identical rule exists; warns when the rule applies to all users |
| `plan_delete_zone_acl_rule` | same as add | Finds the rule among the zone's current rules (ignoring type order; `description` only needed when two rules differ only by it) and sends the stored rule exactly, because VinylDNS removes rules by exact match. Lists the current rules if none match. |

Read-only helpers that are always available: `list_deleted_zones`
(`name_filter?`, `ignore_access?`, `start_from?`, `max_items?`) and
`list_backend_ids`.

### `confirm_change`

1. Looks up the plan. An unknown or expired token is a tool error.
2. Unless `VINYLDNS_MCP_CONFIRMATION=token`, sends an **elicitation** request to
   the client showing the summary and preview:
   - the user confirms → continue;
   - the user declines → the plan is discarded and nothing is applied;
   - the user dismisses the dialog → nothing is applied and the plan stays pending;
   - the client has no elicitation support, or uses MCP protocol 2026-07-28 or later
     (where a server may not send the client requests) → `auto` continues (relying on the
     client's tool approval prompt), while `elicit` refuses.
3. Removes the token (each token can be used once) and makes the signed API call.
4. Returns the VinylDNS response and how to follow it up. Changes are
   asynchronous: call `wait_for_change` to wait for the result.

### `wait_for_change`

Waits for an asynchronous change to finish, so the model doesn't write its own
polling loop. Polls start 0.5 s apart and back off to every 5 s.

| `kind` | Needs | Finished when |
|---|---|---|
| `record_set_change` | `zone_id` (ID or name), `record_set_id`, `change_id` (from `confirm_change`'s result) | status is `Complete` or `Failed`. A 404 right after submission means "still queued". |
| `batch_change` | `batch_change_id` | status is no longer `PendingProcessing` |
| `zone_change` | `zone_id` (ID or name), `change_id` (the `id` of the zone change from `confirm_change`) | the zone change is `Synced` or `Failed`. Use it after a connect, update, sync or ACL rule change. |
| `zone_deleted` | `zone_id` (the **ID**: a deleted zone's name no longer resolves) | VinylDNS no longer returns the zone |

Why zone work is followed through the *change*, not the zone's status: an update
never sets the zone to Syncing, and a failed sync puts the zone back to Active,
so the zone's status can't tell you when the work finished or whether it worked.
After a connect, the zone (and its name) only exists once VinylDNS has processed
it, so `zone_change` keeps polling through that. Deletes use `zone_deleted`,
because a processed delete removes the zone and its change history.

The result has:
- `done`, the final `status` and `outcome`: `applied`, `failed`, `partially_applied`
  (batch PartialFailure), `not_applied` (batch Rejected or Cancelled), or
  `needs_action` (batch PendingReview or Scheduled);
- `waited_seconds`, `polls`, and the latest object (`result`).

If `timeout_seconds` (default 30, max 300) passes first, it returns the latest
state with `done: false` and `outcome: "pending"` instead of an error; call it
again to keep waiting. If the change was never found at all, the hint says the
IDs may be wrong.

Network errors, 5xx and 429 responses are retried; after 3 in a row the tool
gives up with the error. When the client sends a progress token, the tool sends
a progress notification on every poll, which keeps clients that reset their
timeout on progress from cutting the call off.

**Unverified:** VinylDNS accepts zone names with `/` (classless reverse zones)
and upper-case letters. Names are passed through unchanged (with `/` encoded),
but neither has been tested against a real VinylDNS. Whether name lookups are
case-sensitive depends on the database's collation.

### Record data formats

| Type | Fields |
|---|---|
| A, AAAA | `address` |
| CNAME | `cname` |
| PTR | `ptrdname` |
| NS | `nsdname` (non-apex, approved name servers only) |
| TXT, SPF | `text` |
| MX | `preference`, `exchange` |
| SRV | `priority`, `weight`, `port`, `target` |
| NAPTR | `order`, `preference`, `flags`, `service`, `regexp`, `replacement` |
| DS | `keytag`, `algorithm`, `digesttype`, `digest` |
| SSHFP | `algorithm`, `type`, `fingerprint` |

Hostnames should be fully qualified, with a trailing dot (`target.example.com.`).
