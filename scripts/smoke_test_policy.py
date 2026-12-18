#!/usr/bin/env python3
"""Live smoke test for the tool allowlist and the local write policy.

Runs against the VinylDNS quickstart (see docs/DEVELOPMENT.md). It:

  1. connects the zones it needs through the API (setup only): ok., parent.com.,
     child.parent.com., 1.0.192.in-addr.arpa. and the classless
     192/30.1.0.192.in-addr.arpa.;
  2. shows that VinylDNS itself deletes a record set through the wrong zone (the
     reason the server checks that a record set belongs to the zone given);
  3. checks VINYLDNS_MCP_TOOLS registers only the named tools and groups;
  4. checks VINYLDNS_MCP_POLICY_FILE: zone rules (including the most specific zone
     for batch names and classless reverse zones), record types, TTLs and batch size.

Usage:
  scripts/smoke_test_policy.py [path/to/vinyldns-mcp]
"""
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(__file__))
from smoke_test import Mcp, api  # noqa: E402

ZONES = ["ok.", "parent.com.", "child.parent.com.", "1.0.192.in-addr.arpa.", "192/30.1.0.192.in-addr.arpa."]


def ensure_group():
    status, groups = api("GET", "/groups?groupNameFilter=mcp-policy-smoke")
    for g in (groups or {}).get("groups", []) if status == 200 else []:
        if g["name"] == "mcp-policy-smoke":
            return g["id"]
    status, group = api("POST", "/groups", {
        "name": "mcp-policy-smoke", "email": "test@test.com",
        "members": [{"id": "ok"}], "admins": [{"id": "ok"}]})
    assert status == 200, (status, group)
    return group["id"]


def zone_by_name(name):
    """Looks a zone up by name. Names with "/" use the list endpoint, because the
    reference signer used for setup does not handle an encoded "/" in the path."""
    if "/" not in name:
        status, body = api("GET", f"/zones/name/{name}")
        return body["zone"] if status == 200 else None
    status, body = api("GET", f"/zones?nameFilter={name.rstrip('.')}&ignoreAccess=true")
    return next((z for z in (body or {}).get("zones", []) if z["name"] == name), None) if status == 200 else None


def ensure_zones():
    group_id = None
    ids = {}
    for name in ZONES:
        if zone_by_name(name) is None:
            group_id = group_id or ensure_group()
            status, change = api("POST", "/zones", {"name": name, "email": "test@test.com", "adminGroupId": group_id})
            assert status == 202, (name, status, change)
        for _ in range(60):
            zone = zone_by_name(name)
            if zone and zone["status"] == "Active":
                ids[name] = zone["id"]
                break
            time.sleep(1)
        else:
            raise SystemExit(f"zone {name} did not become active")
    return ids


def wait_rs(zone_id, rs_id, gone=False):
    for _ in range(60):
        status, body = api("GET", f"/zones/{zone_id}/recordsets/{rs_id}")
        if gone and status == 404:
            return
        if not gone and status == 200 and body["recordSet"]["status"] == "Active":
            return
        time.sleep(1)
    raise SystemExit(f"record set {rs_id} did not reach the expected state")


def vinyldns_deletes_through_the_wrong_zone(ids):
    """Direct API: a record set in child.parent.com. deleted via parent.com.'s path."""
    name = f"bypass-{int(time.time())}"
    status, change = api("POST", f"/zones/{ids['child.parent.com.']}/recordsets", {
        "zoneId": ids["child.parent.com."], "name": name, "type": "A", "ttl": 300,
        "records": [{"address": "192.0.2.50"}]})
    assert status == 202, (status, change)
    rs_id = change["recordSet"]["id"]
    wait_rs(ids["child.parent.com."], rs_id)
    status, body = api("DELETE", f"/zones/{ids['parent.com.']}/recordsets/{rs_id}")
    print(f"  VinylDNS DELETE through the wrong zone -> HTTP {status}")
    if status == 202:
        print("  confirmed: VinylDNS accepts it, so the MCP check is needed")
        time.sleep(3)
    else:
        print(f"  VinylDNS refused it ({body}); the MCP check is defence in depth")
        api("DELETE", f"/zones/{ids['child.parent.com.']}/recordsets/{rs_id}")
    return name


def allowlist_checks():
    print("allowlist:")
    mcp = Mcp(VINYLDNS_MCP_TOOLS="read,wait,plan_create_record_set")
    try:
        tools = {t["name"] for t in mcp.request("tools/list", {})["tools"]}
        assert {"list_zones", "wait_for_change", "plan_create_record_set", "confirm_change",
                "discard_pending_change", "list_pending_changes"} <= tools, tools
        assert not tools & {"plan_delete_record_set", "plan_batch_change", "check_zone_dns"}, tools
        print(f"  ok  {len(tools)} tools registered")
    finally:
        mcp.close()


POLICY = """
[zones]
writable = ["ok.", "parent.com.", "*.parent.com.", "1.0.192.in-addr.arpa.", "*.1.0.192.in-addr.arpa."]
read_only = ["child.parent.com.", "192/30.1.0.192.in-addr.arpa."]

[records]
allowed_types = ["A", "TXT", "PTR"]
min_ttl = 300
max_ttl = 86400

[changes]
max_per_confirmation = 2
"""


def policy_checks(ids):
    print("policy:")
    with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False) as f:
        f.write(POLICY)
        path = f.name
    mcp = Mcp(VINYLDNS_MCP_POLICY_FILE=path)
    try:
        def refused(tool, args, needle):
            text = mcp.tool(tool, args, expect_error=True)
            assert needle in text, (needle, text)

        name = f"pol-{int(time.time())}"
        refused("plan_create_record_set", {"zone_id": "child.parent.com.", "name": name, "record_type": "A",
                                           "ttl": 300, "records": [{"address": "192.0.2.1"}]},
                "zone child.parent.com. is read-only")
        refused("plan_create_record_set", {"zone_id": "ok.", "name": name, "record_type": "CNAME",
                                           "ttl": 300, "records": [{"cname": "x.ok."}]},
                "record type CNAME is not allowed")
        refused("plan_create_record_set", {"zone_id": "ok.", "name": name, "record_type": "A",
                                           "ttl": 60, "records": [{"address": "192.0.2.1"}]},
                "TTL 60 is below the minimum of 300")
        plan = mcp.tool("plan_create_record_set", {"zone_id": "ok.", "name": name, "record_type": "A",
                                                   "ttl": 300, "records": [{"address": "192.0.2.1"}]})
        applied = mcp.tool("confirm_change", {"token": plan["token"]})["result"]
        wait_rs(ids["ok."], applied["recordSet"]["id"])
        print("  ok  create in a writable zone applied")

        # Batch: www.child.parent.com lands in child.parent.com. (read-only), not parent.com.
        refused("plan_batch_change", {"changes": [
            {"change_type": "Add", "input_name": f"{name}.child.parent.com.", "record_type": "A", "ttl": 300,
             "record": {"address": "192.0.2.2"}}]}, "zone child.parent.com. is read-only")
        # 192.0.2.193 could land in the classless 192/30 zone, which is read-only.
        refused("plan_batch_change", {"changes": [
            {"change_type": "Add", "input_name": "192.0.1.193", "record_type": "PTR", "ttl": 300,
             "record": {"ptrdname": "x.ok."}}]}, "zone 192/30.1.0.192.in-addr.arpa. is read-only")
        # A forward name inside the classless zone: its zone is found through the zone list.
        refused("plan_batch_change", {"changes": [
            {"change_type": "DeleteRecordSet", "input_name": "193.192/30.1.0.192.in-addr.arpa.",
             "record_type": "CNAME"}]}, "zone 192/30.1.0.192.in-addr.arpa. is read-only")
        refused("plan_batch_change", {"changes": [
            {"change_type": "Add", "input_name": f"{name}-{i}.ok.", "record_type": "A", "ttl": 300,
             "record": {"address": "192.0.2.3"}} for i in range(3)]}, "this batch has 3 changes; the limit is 2")
        refused("plan_batch_change", {"changes": [
            {"change_type": "Add", "input_name": f"{name}-x.ok.", "record_type": "A",
             "record": {"address": "192.0.2.3"}}]}, "set ttl explicitly")
        plan = mcp.tool("plan_batch_change", {"changes": [
            {"change_type": "Add", "input_name": f"{name}-b.parent.com.", "record_type": "TXT", "ttl": 300,
             "record": {"text": "policy smoke"}}]})
        batch = mcp.tool("confirm_change", {"token": plan["token"]})["result"]
        waited = mcp.tool("wait_for_change", {"kind": "batch_change", "batch_change_id": batch["id"]})
        assert waited["done"] and waited["status"] == "Complete", waited
        print("  ok  batch in a writable zone applied")

        # The record set from ok. cannot be deleted through parent.com.
        refused("plan_delete_record_set", {"zone_id": "parent.com.", "record_set_id": applied["recordSet"]["id"]},
                "belongs to zone")
        plan = mcp.tool("plan_delete_record_set", {"zone_id": "ok.", "record_set_id": applied["recordSet"]["id"]})
        mcp.tool("confirm_change", {"token": plan["token"]})
        wait_rs(ids["ok."], applied["recordSet"]["id"], gone=True)
        print("  ok  cleanup")
    finally:
        mcp.close()
        os.unlink(path)


def main():
    ids = ensure_zones()
    print("VinylDNS behaviour:")
    vinyldns_deletes_through_the_wrong_zone(ids)
    allowlist_checks()
    policy_checks(ids)
    print("POLICY SMOKE TEST PASSED")


if __name__ == "__main__":
    main()
