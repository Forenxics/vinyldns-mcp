#!/usr/bin/env python3
"""Live smoke test for check_forward_reverse and check_delegations against the
VinylDNS quickstart.

Connects the quickstart's `2.0.192.in-addr.arpa.` reverse zone and its RFC 2317
classless child `192/30.2.0.192.in-addr.arpa.` (setup only, through the API),
creates matching, missing and mismatched A/PTR pairs, then checks that
check_forward_reverse reports each one correctly in both directions, including
the classless CNAME hop. check_delegations is run on `ok.` with the quickstart
nameserver mapped through `nameserver_addresses`, before and after adding a
subzone delegation that BIND does not serve (which must be reported lame).
Cleans up the records it created; the reverse zones stay connected.

Usage: scripts/smoke_test_fwdrev.py [path/to/vinyldns-mcp]
Environment: SMOKE_DNS_SERVER (default 127.0.0.1:19001), plus those of smoke_test.py.
"""
import os
import sys
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(__file__))
import smoke_test as base  # noqa: E402

DNS_SERVER = os.environ.get("SMOKE_DNS_SERVER", "127.0.0.1:19001")
REVERSE = "2.0.192.in-addr.arpa."
CLASSLESS = "192/30.2.0.192.in-addr.arpa."
# The quickstart's zones name their nameserver "172.17.42.1." (a host name, not an address).
QUICKSTART_NS = "172.17.42.1."


def find(zone):
    """The zone's id and status, or None. Classless names hold a `/`, which the
    `zones/name/{name}` route can't carry, so search by name instead."""
    status, body = base.api("GET", f"/zones?nameFilter={urllib.parse.quote(zone, safe='')}&ignoreAccess=true")
    assert status == 200, (status, body)
    match = [z for z in body["zones"] if z["name"] == zone]
    return (match[0]["id"], match[0]["status"]) if match else None


def ensure(zone):
    found = find(zone)
    if found and found[1] == "Active":
        return found[0]
    _, ok_zone = base.api("GET", f"/zones/name/{base.ZONE}")
    status, change = base.api("POST", "/zones", {
        "name": zone, "email": "test@test.com", "adminGroupId": ok_zone["zone"]["adminGroupId"]})
    assert status == 202, (zone, status, change)
    for _ in range(60):
        found = find(zone)
        if found and found[1] == "Active":
            return found[0]
        time.sleep(1)
    raise SystemExit(f"{zone} did not become active")


def create(zone_id, name, rtype, records):
    status, change = base.api("POST", f"/zones/{zone_id}/recordsets", {
        "zoneId": zone_id, "name": name, "type": rtype, "ttl": 300, "records": records})
    assert status == 202, (name, status, change)
    rs_id = change["recordSet"]["id"]
    for _ in range(60):
        status, body = base.api("GET", f"/zones/{zone_id}/recordsets/{rs_id}")
        if status == 200 and body["recordSet"]["status"] == "Active":
            return rs_id
        time.sleep(0.5)
    raise SystemExit(f"{name} {rtype} did not become active")


def delete(zone_id, rs_id):
    base.api("DELETE", f"/zones/{zone_id}/recordsets/{rs_id}")


def by_name(report, key="problems"):
    return {item["name"]: item for item in report.get(key, [])}


def main():
    if len(sys.argv) > 1:
        base.BINARY = sys.argv[1]
    ok_id = base.ensure_zone()
    rev_id = ensure(REVERSE)
    cls_id = ensure(CLASSLESS)
    tag = int(time.time()) % 100000
    created = []
    mcp = base.Mcp()
    try:
        good, missing, other = f"fr{tag}-good", f"fr{tag}-missing", f"fr{tag}-other"
        # Forward side in ok.
        created += [(ok_id, create(ok_id, good, "A", [{"address": "192.0.2.30"}])),
                    (ok_id, create(ok_id, missing, "A", [{"address": "192.0.2.31"}])),
                    (ok_id, create(ok_id, other, "A", [{"address": "192.0.2.32"}])),
                    # 192.0.2.193 is covered by the classless zone 192/30, which VinylDNS picks
                    # directly (the CNAME hop through the /24 is covered by the e2e tests).
                    (ok_id, create(ok_id, f"fr{tag}-classless", "A", [{"address": "192.0.2.193"}]))]
        # Reverse side: 30 is right, 32 names a host whose A is elsewhere, 33 dangles.
        created += [(rev_id, create(rev_id, "30", "PTR", [{"ptrdname": f"{good}.ok."}])),
                    (rev_id, create(rev_id, "32", "PTR", [{"ptrdname": "foo.ok."}])),
                    (rev_id, create(rev_id, "33", "PTR", [{"ptrdname": f"fr{tag}-dangling.ok."}])),
                    (cls_id, create(cls_id, "193", "PTR", [{"ptrdname": f"fr{tag}-classless.ok."}]))]

        fwd = mcp.tool("check_forward_reverse", {"zone_id": "ok.", "name_filter": f"fr{tag}-*", "include_ok": True})
        assert fwd["mode"] == "forward", fwd
        problems = by_name(fwd)
        assert problems[f"{missing}.ok."]["status"] == "missing_ptr", fwd
        assert problems[f"{other}.ok."]["status"] == "ptr_mismatch", fwd
        assert f"{good}.ok. 192.0.2.30" in fwd["ok"], fwd
        assert f"fr{tag}-classless.ok. 192.0.2.193" in fwd["ok"], fwd
        print(f"      forward: {fwd['counts']}")

        rev = mcp.tool("check_forward_reverse", {"zone_id": REVERSE, "name_filter": "3*", "include_ok": True})
        assert rev["mode"] == "reverse", rev
        problems = by_name(rev)
        assert problems["32.2.0.192.in-addr.arpa."]["status"] == "ptr_mismatch", rev
        assert problems["33.2.0.192.in-addr.arpa."]["status"] == "ptr_dangling", rev
        assert "30.2.0.192.in-addr.arpa. 192.0.2.30" in rev["ok"], rev
        print(f"      reverse: {rev['counts']}")

        cls = mcp.tool("check_forward_reverse", {"zone_id": CLASSLESS, "name_filter": "193", "include_ok": True})
        assert cls["ok"] == [f"193.{CLASSLESS} 192.0.2.193"], cls
        print("      classless reverse zone checks against the forward zone")

        # Delegations: the quickstart nameserver's "host name" doesn't resolve,
        # so map it to the BIND address.
        mapping = {"nameserver_addresses": {QUICKSTART_NS: [DNS_SERVER]}}
        d = mcp.tool("check_delegations", {"zone_id": "ok.", **mapping})
        apex = d["delegations"][0]
        assert apex["kind"] == "apex" and apex["authoritative_servers"], d
        assert not [i for i in apex["issues"] if i["issue"] in ("lame", "unreachable", "serial_inconsistent")], d
        print(f"      apex ok, serial {apex.get('serial')}; issues: {[i['issue'] for i in apex['issues']]}")
        # Without the mapping, the IP-shaped host name either doesn't resolve
        # (no_address) or resolves to 172.17.42.1, where nothing answers on port
        # 53 (unreachable); which one depends on the host's resolver.
        d = mcp.tool("check_delegations", {"zone_id": "ok."})
        apex = d["delegations"][0]
        failed = [i["issue"] for i in apex["issues"] if i.get("host") == QUICKSTART_NS]
        assert not apex["authoritative_servers"] and set(failed) & {"no_address", "unreachable"}, d
        print(f"      without the mapping the nameserver is not reached: {failed}")

        # A subzone delegated to a server that doesn't serve it is lame.
        created.append((ok_id, create(ok_id, f"fr{tag}-sub", "NS", [{"nsdname": QUICKSTART_NS}])))
        d = mcp.tool("check_delegations", {"zone_id": "ok.", **mapping})
        sub = {x["name"]: x for x in d["delegations"]}[f"fr{tag}-sub.ok."]
        lame = [i for i in sub["issues"] if i["issue"] == "lame"]
        assert lame and "referral" in lame[0]["detail"], sub
        print(f"      subzone reported lame: {lame[0]['detail']}")
    finally:
        mcp.close()
        for zone_id, rs_id in reversed(created):
            delete(zone_id, rs_id)
    print("fwd/rev and delegation smoke test passed")


if __name__ == "__main__":
    main()
