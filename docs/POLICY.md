# Tool allowlist and write policy

You can narrow what this server lets an agent do in two ways, on top of
VinylDNS's own permissions:

- **`VINYLDNS_MCP_TOOLS`** decides which tools exist for the client at all.
- **`VINYLDNS_MCP_POLICY_FILE`** limits what the write tools may plan and apply:
  which zones, which record types, which TTLs and how large a batch change can be.

Neither setting can widen access. Both are read once at startup: restart the
server to change them. A mistake in either one stops the server with a
message that names the setting.

## Tool allowlist: `VINYLDNS_MCP_TOOLS`

A comma-separated list of tool names and groups. Case and spaces are ignored.

| Group | Tools |
|---|---|
| `read` | VinylDNS read tools: `check_connection`, `list_*`, `get_*`, `search_record_sets`, `list_deleted_zones`, `list_backend_ids` (not the DNS check or `wait_for_change`) |
| `dns` | `check_record_set_dns`, `check_zone_dns`, `check_forward_reverse`, `check_delegations` |
| `wait` | `wait_for_change` |
| `write` | `plan_create_record_set`, `plan_update_record_set`, `plan_delete_record_set`, `plan_batch_change`, `plan_cancel_batch_change`, `confirm_change`, `discard_pending_change`, `list_pending_changes` |
| `admin` | `plan_approve_batch_change`, `plan_reject_batch_change`, `plan_connect_zone`, `plan_update_zone`, `plan_sync_zone`, `plan_delete_zone`, `plan_add_zone_acl_rule`, `plan_delete_zone_acl_rule` |
| `all` | Every tool the write and admin settings allow |

Rules:

- **Unset:** every tool the write and admin settings allow is registered.
  This is the default.
- **The allowlist only narrows.** Naming a write tool or the `write` group
  without `VINYLDNS_MCP_ENABLE_WRITES=true` stops startup, and the same goes for
  admin tools without `VINYLDNS_MCP_ENABLE_ADMIN=true`. `all` never fails; it
  just takes what the settings allow.
- **Plan tools need their companions.** If any `plan_*` tool is registered,
  `confirm_change`, `discard_pending_change` and `list_pending_changes` are added
  automatically, and the server logs that it did so.
- **Unknown names stop startup.** The message suggests the closest name and lists
  every valid name. A variable that is set but empty (for example a template that
  expanded to nothing) also stops startup. Unset it to remove the restriction.
- The registered tools are logged at startup.

Examples:

```sh
# An auditing agent: reads and DNS checks, nothing else
VINYLDNS_MCP_TOOLS=read,dns

# An agent that only adds records
VINYLDNS_MCP_ENABLE_WRITES=true
VINYLDNS_MCP_TOOLS=read,wait,plan_create_record_set
```

## Write policy: `VINYLDNS_MCP_POLICY_FILE`

The path to a TOML file. Every key is optional; a missing section or key means
no restriction.

```toml
[zones]
# If present, writes go only to these zones.
writable  = ["example.com.", "*.dev.example.com.", "2.0.192.in-addr.arpa."]
# Never written, even if writable matches. Wins over writable.
read_only = ["prod.example.com."]

[records]
# If present, only these record types may be written.
allowed_types = ["A", "AAAA", "CNAME", "TXT", "PTR"]
min_ttl = 300
max_ttl = 86400

[changes]
# The largest batch change that may be submitted or approved.
max_per_confirmation = 20
```

### Zone patterns

- `example.com.` matches that zone only. Case and the trailing dot don't matter.
- `*.example.com.` matches every zone **below** `example.com.` (`dev.example.com.`,
  `a.b.example.com.`), but not `example.com.` itself. List both if you want both.

**Rules apply to VinylDNS zones, not to names.** A record belongs to the zone
VinylDNS stores it in. Suppose `prod.example.com.` is not connected to VinylDNS
as its own zone. Then names under it are records of `example.com.`, and they are
allowed if `example.com.` is writable.

### What each tool checks

Checks run when a plan is made, before a token is issued, so the agent gets
the reason straight away. A refusal is a tool error that starts with `policy:`.
`confirm_change` checks again before anything is sent, using what was found
when the plan was made. It does not look the zones up again. Two things can
therefore escape the policy:

- **A zone created between plan and confirm.** It can change which zone
  VinylDNS picks for a batch name. Plans expire after 10 minutes by default.
- **A batch change that goes to manual review.** VinylDNS works out its zones
  again when a reviewer approves it. If that approval happens outside this
  server, the policy is not consulted.

| Tool | Zone | Record type | TTL | Batch size |
|---|---|---|---|---|
| `plan_create_record_set` | the zone | yes | yes | – |
| `plan_update_record_set` | the zone | the record set's type | only if the TTL changes | – |
| `plan_delete_record_set` | the zone | the record set's type | – | – |
| `plan_batch_change` | each change's zone (see below) | each change | each `Add` | yes |
| `plan_approve_batch_change` | as for a batch change | each change | each `Add` | yes |
| zone tools (connect, update, sync, delete, ACL rules) | the zone | – | – | – |
| `plan_cancel_batch_change`, `plan_reject_batch_change` | not checked: nothing is applied to DNS | | | |

Details:

- **TTL on updates.** An update is checked only when it changes the TTL. A record
  set whose TTL is already outside the bounds can still have its records changed.
- **Batch `Add` without a `ttl`.** When the policy has TTL bounds, it is refused.
  Without a `ttl`, VinylDNS uses the existing record set's TTL or its own
  configured default (7200 unless changed), and neither can be checked here.
- **Batch types.** The batch API accepts only A, AAAA, CNAME, MX, NAPTR, NS,
  PTR, SRV and TXT. If `allowed_types` includes DS, SPF or SSHFP, the server
  logs a warning at startup: those types can only be written with the record
  set tools.
- **Batch size.** `max_per_confirmation` counts the changes in one batch change.
  A single record set operation counts as one change, however many records it
  has. VinylDNS has its own limit (1000 by default).

### How batch changes find their zone

A batch change names records (`www.example.com.`, `192.0.2.10`), not zones. The
server works out the zone the same way VinylDNS does, and only when the policy
has zone rules:

- **Forward names** go to the most specific zone that exists. For
  `www.dev.example.com.`, the server tries `www.dev.example.com.`, then
  `dev.example.com.`, `example.com.` and `com.`, and stops at the first zone
  VinylDNS has. That takes one API call per name label at most, cached across
  the batch.
- **IPv4 PTR** (`192.0.2.10`) goes to the /24 zone `2.0.192.in-addr.arpa.`, or to
  a classless zone below it such as `0/25.2.0.192.in-addr.arpa.`. The server
  finds those with one zone-list call. Every one of them, plus the /24 zone if
  it exists, must be allowed. This errs on the side of refusing: if one /25 is
  read-only, a PTR in the other /25 is refused too. VinylDNS doesn't sort that
  list, so a second page could skip zones. If more than 100 zones lie below
  one /24, the plan is refused.
- **Zone names containing `/`** (classless zones met while walking a forward
  name, such as `10.0/25.2.0.192.in-addr.arpa.`) are looked up through the zone
  list with an exact name filter, not through `/zones/name/`.
- **IPv6 PTR** goes to the most specific reverse zone within a nibble window that
  is set in the VinylDNS server's configuration, which the server can't see. So
  every existing reverse zone that contains the address must be allowed.
- A PTR whose input name is not an IP address is refused, as VinylDNS would.
- If no zone contains a name, the plan is refused.
- **Failures refuse the plan.** Only a "not found" answer counts as "no zone
  here". Any other failure (permissions, server errors, timeouts) refuses the
  plan.

### The policy is visible to the agent

When writes are enabled, the server's instructions to the client include a
one-line summary of the active policy, for example: "A local policy limits
writes: writes only to zones example.com.; never to zones prod.example.com.;
TTL 300..86400 (always set ttl explicitly)." The agent can plan within the
limits instead of finding them by trial and error.

### Validation at startup

The server refuses to start if:

- the file is missing, unreadable or not valid TOML;
- a key is unknown (typos are caught, e.g. `[zone]` instead of `[zones]`);
- a record type is unknown;
- `min_ttl` or `max_ttl` is below 30 (the server's own minimum, so the bound
  would have no effect), above VinylDNS's maximum, or `min_ttl > max_ttl`;
- `max_per_confirmation` is 0;
- a zone pattern is not a zone name or `*.` plus a zone name.

A policy with writes disabled is allowed, but logged as a warning, since there
is nothing to limit.
