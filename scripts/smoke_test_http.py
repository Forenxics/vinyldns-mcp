#!/usr/bin/env python3
"""Live smoke test for the HTTP transport (VINYLDNS_MCP_TRANSPORT=http).

Runs against the VinylDNS quickstart (see docs/DEVELOPMENT.md) with two of its
users: `ok` (owns zone ok.) and `dummy` (no access to it). It checks:

  1. health endpoints, and that bad or locked credentials get the same 401;
  2. each user sees and changes only what VinylDNS lets them;
  3. a plan made by one user cannot be seen, confirmed or discarded by the
     other, and a session cannot be used with someone else's keys;
  4. caller-chosen nameservers are refused by default, and allowed only by an
     operator rule (VINYLDNS_MCP_DNS_ALLOWED_NETS) when caller targets are on;
  5. TLS: a self-signed certificate serves HTTP/1.1 over TLS, and plain HTTP
     on the TLS port fails (skipped if openssl is not installed).

Cleans up the record it creates. Uses only the Python standard library.

Usage: scripts/smoke_test_http.py [path/to/vinyldns-mcp]
Environment: VINYLDNS_API_URL (default http://localhost:9000),
             SMOKE_DNS_SERVER (default 127.0.0.1:19001)
"""
import http.client
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(__file__))
from smoke_test import API, BINARY, ensure_zone  # noqa: E402

DNS_SERVER = os.environ.get("SMOKE_DNS_SERVER", "127.0.0.1:19001")
OK = ("okAccessKey", "okSecretKey")
DUMMY = ("dummyAccessKey", "dummySecretKey")
LOCKED = ("lockedAccessKey", "lockedSecretKey")
GENERIC_401 = '{"error":"invalid VinylDNS credentials"}'

# Never send loopback requests through an HTTP proxy from the environment.
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Server:
    """The binary in HTTP mode on a free loopback port."""

    def __init__(self, scheme="http", context=None, **extra_env):
        self.port = free_port()
        env = {k: v for k, v in os.environ.items()
               if not k.startswith("VINYLDNS_") or k == "VINYLDNS_API_URL"}
        env.update(VINYLDNS_API_URL=API, VINYLDNS_MCP_TRANSPORT="http",
                   VINYLDNS_MCP_HTTP_BIND=f"127.0.0.1:{self.port}",
                   VINYLDNS_MCP_ENABLE_WRITES="true", VINYLDNS_MCP_CONFIRMATION="token",
                   VINYLDNS_MCP_HTTP_ALLOW_TOKEN_CONFIRMATION="unsafe", VINYLDNS_MCP_LOG="warn",
                   **extra_env)
        self.p = subprocess.Popen([BINARY], env=env)
        self.base = f"{scheme}://localhost:{self.port}"
        self.context = context
        for _ in range(100):
            try:
                if self.get("/healthz")[0] == 200:
                    return
            except (urllib.error.URLError, ConnectionError, ssl.SSLError):
                pass
            time.sleep(0.1)
        self.close()
        raise SystemExit("the HTTP server did not start")

    def request(self, method, path, headers=None, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method, headers={
            "Accept": "application/json, text/event-stream", "Content-Type": "application/json",
            **(headers or {})})
        handlers = [urllib.request.ProxyHandler({})]
        if self.context:
            handlers.append(urllib.request.HTTPSHandler(context=self.context))
        try:
            with urllib.request.build_opener(*handlers).open(req, timeout=30) as r:
                return r.status, dict(r.headers), r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read().decode()

    def get(self, path):
        return self.request("GET", path)

    def close(self):
        self.p.terminate()
        try:
            self.p.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.p.kill()


def keys(k):
    return {"X-VinylDNS-Access-Key": k[0], "X-VinylDNS-Secret-Key": k[1]}


def rpc_result(body):
    """The JSON-RPC message in a JSON or server-sent-events response."""
    for line in reversed(body.splitlines()):
        line = line.removeprefix("data:").strip()
        if line.startswith("{"):
            return json.loads(line)
    return json.loads(body)


class Session:
    def __init__(self, server, k):
        self.server, self.keys, self.next_id = server, k, 1
        status, headers, body = server.request("POST", "/mcp", keys(k), {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "http-smoke", "version": "0"}}})
        assert status == 200, (status, body)
        self.id = {k.lower(): v for k, v in headers.items()}["mcp-session-id"]
        status, _, _ = self.post({"jsonrpc": "2.0", "method": "notifications/initialized"})
        assert status == 202, status

    def post(self, msg, k=None):
        headers = {**keys(k or self.keys), "Mcp-Session-Id": self.id, "MCP-Protocol-Version": "2025-06-18"}
        return self.server.request("POST", "/mcp", headers, msg)

    def tool(self, name, args=None, expect_error=False):
        self.next_id += 1
        status, _, body = self.post({"jsonrpc": "2.0", "id": self.next_id, "method": "tools/call",
                                     "params": {"name": name, "arguments": args or {}}})
        assert status == 200, (name, status, body)
        result = rpc_result(body)["result"]
        text = result["content"][0]["text"]
        if bool(result.get("isError")) != expect_error:
            raise AssertionError(f"{name}: unexpected isError={result.get('isError')}: {text}")
        print(f"  ok  {name}{' (refused)' if expect_error else ''}")
        return text if expect_error else json.loads(text)

    def close(self):
        status, _, _ = self.server.request("DELETE", "/mcp", {**keys(self.keys), "Mcp-Session-Id": self.id})
        assert status == 202, status


def wait_complete(session, zone_id, applied):
    change = applied["result"]
    out = session.tool("wait_for_change", {"kind": "record_set_change", "zone_id": zone_id,
                                           "record_set_id": change["recordSet"]["id"],
                                           "change_id": change["id"], "timeout_seconds": 60})
    assert out["done"] and out["status"] == "Complete", out
    return change["recordSet"]["id"]


def check_auth(server):
    print("authentication:")
    assert server.get("/healthz")[0] == 200
    assert server.get("/healthz?ready")[0] == 200
    print("  ok  /healthz and /healthz?ready")
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
    for label, headers in [("no keys", {}), ("wrong secret", keys((OK[0], "wrongSecretKey"))),
                           ("locked account", keys(LOCKED)), ("bearer token", {"Authorization": "Bearer x"})]:
        status, _, body = server.request("POST", "/mcp", headers, init)
        assert (status, body) == (401, GENERIC_401), (label, status, body)
        print(f"  ok  {label} -> 401")
    status, _, _ = server.request("GET", "/mcp", {**keys(OK), "Host": "evil.example"})
    assert status == 403, status
    print("  ok  unexpected Host -> 403")


def check_isolation(server, zone_id):
    print("per-user access and isolation:")
    ok, dummy = Session(server, OK), Session(server, DUMMY)
    try:
        assert any(z["name"] == "ok." for z in ok.tool("list_zones")["zones"])
        assert not any(z["name"] == "ok." for z in dummy.tool("list_zones")["zones"])
        dummy.tool("plan_create_record_set", {"zone_id": zone_id, "name": "http-smoke-dummy",
                                              "record_type": "A", "ttl": 300,
                                              "records": [{"address": "192.0.2.70"}]}, expect_error=True)

        plan = ok.tool("plan_create_record_set", {"zone_id": zone_id, "name": "http-smoke", "record_type": "A",
                                                  "ttl": 300, "records": [{"address": "192.0.2.71"}]})
        assert dummy.tool("list_pending_changes")["pending"] == []
        dummy.tool("confirm_change", {"token": plan["token"]}, expect_error=True)
        assert dummy.tool("discard_pending_change", {"token": plan["token"]})["discarded"] is False
        # ok's session with dummy's keys: as if the session did not exist.
        status, _, _ = ok.post({"jsonrpc": "2.0", "id": 99, "method": "tools/list"}, k=DUMMY)
        assert status == 404, status
        print("  ok  another user's session -> 404")

        rs_id = wait_complete(ok, zone_id, ok.tool("confirm_change", {"token": plan["token"]}))
        print("  ok  the creator confirmed the change")
        plan = ok.tool("plan_delete_record_set", {"zone_id": zone_id, "record_set_id": rs_id})
        change = ok.tool("confirm_change", {"token": plan["token"]})["result"]
        ok.tool("wait_for_change", {"kind": "record_set_change", "zone_id": zone_id, "record_set_id": rs_id,
                                    "change_id": change["id"], "timeout_seconds": 60})
    finally:
        ok.close()
        dummy.close()
    print("  ok  sessions closed")


def check_dns(zone_id):
    print("DNS targets:")
    args = {"zone_id": zone_id, "nameservers": [DNS_SERVER], "name_filter": "http-smoke-none"}
    server = Server()
    try:
        s = Session(server, OK)
        text = s.tool("check_zone_dns", args, expect_error=True)
        assert "refused_by_policy" in text, text
        s.close()
    finally:
        server.close()
    host, port = DNS_SERVER.rsplit(":", 1)
    server = Server(VINYLDNS_MCP_HTTP_DNS_CALLER_TARGETS="true",
                    VINYLDNS_MCP_DNS_ALLOWED_NETS=f"{host}/32:{port}")
    try:
        s = Session(server, OK)
        out = s.tool("check_zone_dns", args)
        assert "refused_by_policy" not in json.dumps(out), out
        print(f"  ok  {DNS_SERVER} allowed by VINYLDNS_MCP_DNS_ALLOWED_NETS")
        s.close()
    finally:
        server.close()


def check_tls():
    print("TLS:")
    if not shutil.which("openssl"):
        print("  skip  openssl not found")
        return
    with tempfile.TemporaryDirectory() as d:
        cert, key = os.path.join(d, "cert.pem"), os.path.join(d, "key.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                        "-nodes", "-days", "1", "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=DNS:localhost", "-keyout", key, "-out", cert],
                       check=True, capture_output=True)
        os.chmod(key, 0o600)
        context = ssl.create_default_context(cafile=cert)
        server = Server("https", context, VINYLDNS_MCP_HTTP_TLS_CERT=cert, VINYLDNS_MCP_HTTP_TLS_KEY=key)
        try:
            s = Session(server, OK)
            assert any(z["name"] == "ok." for z in s.tool("list_zones")["zones"])
            s.close()
            print("  ok  MCP over HTTPS with a self-signed certificate")
            try:
                OPENER.open(f"http://localhost:{server.port}/healthz", timeout=5)
                raise AssertionError("plain HTTP worked on the TLS port")
            except (urllib.error.URLError, ConnectionError, http.client.HTTPException):
                print("  ok  plain HTTP on the TLS port fails")
        finally:
            server.close()


def main():
    zone_id = ensure_zone()
    server = Server()
    try:
        check_auth(server)
        check_isolation(server, zone_id)
    finally:
        server.close()
    check_dns(zone_id)
    check_tls()
    print("HTTP smoke test passed")


if __name__ == "__main__":
    main()
