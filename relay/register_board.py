"""Has the verifier grant a board an operation, or revoke one. A board registers itself when it enrolls (relay.py, serial command E).
(A record file with k_auth, as used by the tests, is also registered here: POST /register.)
Standard library only.

    python relay\\register_board.py boards\\board1\\device.json --grant read:res1                 grant (valid 60 min), after the board enrolled
    python relay\\register_board.py boards\\board1\\device.json --revoke <grant id or *>          revoke a grant, or the whole device
A grant or revocation is a privilege change: it ends the device's session, so establish a new one afterwards (send S to the board).
Options: --valid-min 60   how long the grant is valid;  --server http://127.0.0.1:8310
Every grant gets a new id (G-<id_d>-<op>-<res>-<unix time>), because the server refuses an id it has seen before.
Each call is timed (this script's clock, the whole HTTP exchange) and appended to logs\grant_timings.csv; the server's own time for /register,
/grant and /revoke is in logs\server_timings.csv (endpoint "register" or "events"; the same grant id is the key).
"""
import argparse
import csv
import json
import os
import time
import urllib.error
import urllib.request

def call(method, url, body=None):
    req = urllib.request.Request(url, data=None if body is None else json.dumps(body).encode(), method=method, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        body = e.read()
        if e.code in (409, 422) and body:
            return json.loads(body)
        raise SystemExit(f"{url}: HTTP {e.code} {body.decode(errors='replace')}")

def timed(call_name, key, id_d, f):
    t0 = time.perf_counter()
    r = f()
    ms = (time.perf_counter() - t0) * 1000
    d = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "logs")
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, "grant_timings.csv")
    new = not os.path.exists(path)
    with open(path, "a", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        if new:
            w.writerow(["time", "call", "key", "id_d", "client_ms"])
        w.writerow([time.strftime("%Y-%m-%d %H:%M:%S"), call_name, key, id_d, f"{ms:.3f}"])
    return r, ms

ap = argparse.ArgumentParser()
ap.add_argument("record")
ap.add_argument("--grant", default="", help="op:res, e.g. read:res1")
ap.add_argument("--no-register", action="store_true", help="skip POST /register (the board is already registered)")
ap.add_argument("--revoke", default="", help="grant id to revoke, or * for the whole device")
ap.add_argument("--valid-min", type=int, default=60, help="grant validity in minutes")
ap.add_argument("--server", default="http://127.0.0.1:8310")
a = ap.parse_args()
rec = json.load(open(a.record))
if not a.no_register and "k_auth" in rec:
    r, ms = timed("register", "", rec["id_d"], lambda: call("POST", a.server + "/register", {"id_d": rec["id_d"], "k_auth": rec["k_auth"], "helper": rec["helper"]}))
    print("register:", r, "(id_d", rec["id_d"], f")  {ms:.1f} ms")
if a.grant:
    op, res = a.grant.split(":")
    id_g = f"G-{rec['id_d']}-{op}-{res}-{int(time.time())}"
    r, ms = timed("grant", id_g, rec["id_d"], lambda: call("POST", a.server + "/grant", {"id_d": rec["id_d"], "id_g": id_g, "op": op, "res": res,
                                                                                         "scope": {}, "valid_ms": a.valid_min * 60_000}))
    print("grant   :", r["result"], f"(valid {a.valid_min} min)  {ms:.1f} ms")
    print("grant id:", id_g)
if a.revoke:
    r, ms = timed("revoke", a.revoke, rec["id_d"], lambda: call("POST", a.server + "/revoke", {"id_d": rec["id_d"], "id_g": a.revoke}))
    print("revoke  :", r["result"], f" {ms:.1f} ms")
