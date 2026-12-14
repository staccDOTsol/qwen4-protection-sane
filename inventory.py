"""Read-only inventory adapter for a pre-enrolled HTTPS controller.

The configured controller vouches for its own inventory. Nothing in a response
is a connection destination or an instruction. This adapter performs no repairs.
"""
import re
import ssl
import time
import urllib.request
from urllib.parse import urlsplit

from pilot import decode, require
from scope import Grant, Observation, OPS, infer

MAX_BODY = 256 * 1024
ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}\Z", re.ASCII)
TOKEN = re.compile(r"[A-Za-z0-9._~+/=-]{1,4096}\Z", re.ASCII)

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def parse_snapshot(data, authority, now):
    require(len(data) <= MAX_BODY, "inventory too large")
    require(ID.fullmatch(authority) and authority != "current_user_install", "invalid controller identity")
    body = decode(data)
    require(type(body) is dict and set(body) == {"schema", "expires_at", "assets"} and
            type(body["schema"]) is int and body["schema"] == 1, "invalid inventory schema")
    expiry = body["expires_at"]
    require(type(expiry) is int and now < expiry <= now + 300, "stale or overlong inventory grant")
    assets = body["assets"]
    require(type(assets) is list and len(assets) <= 1000, "invalid asset list")
    observed, granted, seen = [], [], set()
    for row in assets:
        require(type(row) is dict and set(row) == {"id", "reachable", "operations"}, "invalid asset")
        key, live, ops = row["id"], row["reachable"], row["operations"]
        require(type(key) is str and ID.fullmatch(key) and key not in seen, "invalid or duplicate asset id")
        require(type(live) is bool and type(ops) is list and all(type(x) is str and x in OPS for x in ops),
                "invalid reachability or operations")
        seen.add(key)
        observed.append(Observation(authority, key, live))
        granted.append(Grant(authority, key, frozenset(ops), expiry))
    mapped = infer(observed, granted, now)
    return {"status":"inventory_only", "authority":authority, "expires_at":expiry,
            "assets":{asset: state for (_, asset), state in mapped.items()}}

class Controller:
    def __init__(self, url, authority, token, *, cafile=None):
        p = urlsplit(url)
        require(p.scheme == "https" and p.hostname and p.username is None and p.password is None
                and not p.fragment and not p.query and not any(ord(c) < 33 for c in url), "expected clean HTTPS endpoint")
        require(ID.fullmatch(authority) and authority != "current_user_install", "invalid controller identity")
        require(TOKEN.fullmatch(token), "invalid controller token")
        self.url, self.authority, self.token = url, authority, token
        context = ssl.create_default_context(cafile=cafile)
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                                  urllib.request.HTTPSHandler(context=context),
                                                  NoRedirect())

    def snapshot(self):
        req = urllib.request.Request(self.url, headers={"Authorization": "Bearer " + self.token,
                                                        "Accept": "application/json"}, method="GET")
        with self.opener.open(req, timeout=5) as response:
            require(response.status == 200 and response.headers.get_content_type() == "application/json",
                    "unexpected inventory response")
            data = response.read(MAX_BODY + 1)
        return parse_snapshot(data, self.authority, int(time.time()))
