"""The protocol phase by phase, against the verifier. No network, no board, no dataset: devices are simulated with random PSK and PUF keys.
Hashes and MACs that the paper defines are recomputed here with hashlib/hmac only, so the library is not checked against itself.
Run from the repository root:  python server\\test_phases.py
"""
import hashlib
import hmac
import os
import secrets
import struct
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))
from fhm import crypto, history
from fhm.protocol import session_message, transaction_message
from state_perdevice import SYSTEM, PerDeviceVerifier

results = []

def check(name, cond, detail=""):
    results.append(bool(cond))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"   [{detail}]" if detail else ""))

def tlv(tag, body):
    return tag + struct.pack(">I", len(body)) + body

def s_(x):
    return tlv(b"s", x.encode())

def b_(x):
    return tlv(b"b", x)

def i_(x):
    return tlv(b"i", str(x).encode())

def l_(*x):
    return tlv(b"l", b"".join(x))

def sha(x):
    return hashlib.sha256(x).digest()

def mac(k, m):
    return hmac.new(k, m, hashlib.sha256).digest()

CLOCK = [int(time.time() * 1000)]
V = PerDeviceVerifier("gw-A", clock=lambda: CLOCK[0], session_ttl_ms=300_000)
A, B = 2001, 2002
KEYS = {i: crypto.auth_key(secrets.token_bytes(32), secrets.token_bytes(32), i) for i in (A, B)}

def state(i=SYSTEM):
    return V.device_state(i)

def grant(i, op="read", res="res1", by=None, gid=None, scope=None):
    s = state()
    gid = gid or f"G{i}-{secrets.token_hex(3)}"
    r = V.append_event((by or V).grant_event(i, gid, op, res, scope or {}, s["policy_version"], s["epoch"], CLOCK[0], CLOCK[0] + 3_600_000))
    return r, gid

def auth_msg(i, key=None, ch=None):
    ch = ch or V.issue_auth_challenge(i)
    a = {"id_d": i, "n": ch["n"], "id_v": ch["id_v"]}
    return {**a, "proof": mac(key or KEYS[i], session_message(a)).hex()}

def login(i, key=None):
    return V.establish_session(auth_msg(i, key))

def request(i, sid, op="read", res="res1", ctx=None, key=None, t=None):
    t = t or V.issue_tuple(i)
    q = {"id_d": i, "sid": sid, "op": op, "res": res, "ctx": ctx or {}, "e": t["e"], "n": t["n"], "r_j": t["r_j"], "id_v": t["id_v"]}
    return {**q, "proof": mac(key or KEYS[i], transaction_message(q)).hex()}

def go(m):
    return V.authorize(m, record_access=True)

def failed(d, name):
    return (not d.accepted) and name in d.failed()

print("== Phase I: enrollment and registration")
for i in (A, B):
    V.register_device({"id_d": i, "k_auth": KEYS[i], "helper": {}})
check("R_0 = H(\"FH-MFAz/genesis/v1\" || ID_D || e_0), v_0 = 0", state(A)["root"] == sha(l_(s_("FH-MFAz/genesis/v1"), i_(A), i_(0))).hex() and state(A)["version"] == 0)
check("every device has its own R_0", state(A)["root"] != state(B)["root"])

print("\n== Phase II: session establishment")
d = login(A)
sid = d.sid
check("both factors: a session is created with a lifetime", d.accepted and len(sid) == 32 and d.ttl_ms == 300_000, d.reason)
rec = V.sessions.record(sid)
check("the session record holds ID_D, the protocol profile and the status", rec["id_d"] == A and rec["profile"] == "FH-MFAz/v1" and rec["status"] == "active")
check("creating a session writes nothing into the history", state(A)["version"] == 0)
check("a session alone grants nothing: the request is rejected (Grant)", failed(go(request(A, sid)), "Grant"))
check("a wrong key (a missing factor) creates no session", failed(login(A, secrets.token_bytes(32)), "DeviceProofValid"))
m = auth_msg(A)
first = V.establish_session(m)
check("a replayed authentication message creates no session", first.accepted and failed(V.establish_session(m), "Fresh"))
check("the new session supersedes the earlier one (rotation)", V.sessions.check(sid, A) == (False, "session superseded"))
t = V.issue_tuple(A)
check("a request nonce cannot be used to authenticate", failed(V.establish_session(auth_msg(A, ch={"n": t["n"], "id_v": t["id_v"]})), "Fresh"))
ch = V.issue_auth_challenge(A)
grant(A)
sid = login(A).sid
check("an authentication nonce cannot be used for a request", failed(go(request(A, sid, t={**V.issue_tuple(A), "n": ch["n"]})), "Fresh"))
grant(A, "write", "res1")
check("a new grant (privilege change) ends the session", failed(go(request(A, sid)), "SessionValid"))
sid = login(A).sid
d = go(request(A, sid))
check("after authenticating again the request is accepted", d.accepted, d.reason)
check("an accepted access does not end the session", go(request(A, sid)).accepted)
CLOCK[0] += 300_001
check("the session expires after its lifetime", failed(go(request(A, sid)), "SessionValid"))
sid, sid_b = login(A).sid, login(B).sid
check("a session of device B is not valid for device A", failed(go(request(A, sid_b)), "SessionValid"))
check("an unknown session id is rejected", failed(go(request(A, secrets.token_hex(16))), "SessionValid"))

print("\n== Phase III: protected request generation")
tup = V.issue_tuple(A)
m = request(A, sid, ctx={"zone": "lab"}, t=tup)
q = l_(i_(A), b_(bytes.fromhex(sid)), s_("read"), s_("res1"), tlv(b"d", s_("zone") + s_("lab")), i_(tup["e"]),
       b_(bytes.fromhex(tup["n"])), b_(bytes.fromhex(tup["r_j"])), s_(tup["id_v"]))
check("pi_D = HMAC(K_auth, \"FH-MFAz/transaction/v1\" || Encode(ID_D, sid, op, res, ctx, e, n, R_j, ID_V))",
      m["proof"] == mac(KEYS[A], s_("FH-MFAz/transaction/v1") + q).hex())
tup = V.issue_auth_challenge(A)
check("pi_A = HMAC(K_auth, \"FH-MFAz/session/v1\" || Encode(ID_D, n, ID_V))",
      auth_msg(A, ch=tup)["proof"] == mac(KEYS[A], s_("FH-MFAz/session/v1") + l_(i_(A), b_(bytes.fromhex(tup["n"])), s_(tup["id_v"]))).hex())
for field, value in (("op", "write"), ("res", "res2"), ("ctx", {"zone": "office"}), ("sid", sid_b), ("e", 7), ("id_v", "gw-B"), ("n", "00" * 16), ("r_j", "11" * 32)):
    x = {**request(A, sid), field: value}
    check(f"changing {field} after signing is rejected: DeviceProofValid", failed(go(x), "DeviceProofValid"))
a = auth_msg(A)
x = request(A, sid)
check("an authentication proof is not a transaction proof", failed(go({**x, "proof": a["proof"]}), "DeviceProofValid"))
check("a transaction proof is not an authentication proof", failed(V.establish_session({**a, "proof": x["proof"]}), "DeviceProofValid"))
check("a request without sid is malformed", failed(go({k: v for k, v in x.items() if k != "sid"}), "Wellformed"))

print("\n== Phase IV: the verifier creates an authorization event, validates it and updates the history")
s = state()
default_policy = V.admin_policy
V.admin_policy = {"ops": ("read",), "res": ("res1",), "admin": False}
check("a policy limited to read on res1 allows that grant", grant(B, "read", "res1")[0][0] == "committed")
r = grant(B, "read", "res2")[0]
check("that policy has no authority over res2", r[0] == "rejected" and "authority" in r[1], r[1])
r = grant(B, "write", "res1")[0]
check("that policy has no authority to grant write", r[0] == "rejected" and "authority" in r[1], r[1])
check("without administrative rights the epoch cannot be advanced", V.append_event(V.epoch_event(s["epoch"] + 1, s["policy_version"], CLOCK[0]))[0] == "rejected")
check("without administrative rights a whole device cannot be revoked", V.append_event(V.revoke_event(B, "*", s["policy_version"], s["epoch"], CLOCK[0]))[0] == "rejected")
V.admin_policy = default_policy
check("the default policy has no authority outside res*", grant(B, "read", "door")[0][0] == "rejected")
r = grant(B, by=PerDeviceVerifier("gw-B"))[0]
check("an event of another verifier is rejected", r[0] == "rejected" and "another verifier" in r[1], r[1])
r = grant(B, by=PerDeviceVerifier("gw-A"))[0]
check("a forged event (ID_V right, wrong signing key) is rejected", r[0] == "rejected" and "signature" in r[1], r[1])
access = history.sign_event(V._priv, history.make_event(B, "G-x", "read", "res1", {}, s["policy_version"], s["epoch"], CLOCK[0], CLOCK[0], "access", V.id))
check("an access event cannot be added through Phase IV", V.append_event(access)[0] == "rejected")
before = state(B)
ev = V.grant_event(B, "G-hand", "read", "res1", {}, s["policy_version"], s["epoch"], CLOCK[0], CLOCK[0] + 1000)
r = V.append_event(ev)
want = sha(l_(s_("FH-MFAz/history/v1"), b_(bytes.fromhex(before["root"])), b_(history.event_bytes(ev["T"]))))
check("R_{j+1} = H(\"FH-MFAz/history/v1\" || R_j || Encode(T_j)), v_{j+1} = v_j + 1", r[0] == "committed" and r[1] == want.hex() and r[2] == before["version"] + 1)
ch_b = V._pds.chain(B)
snap = ch_b.snapshot()
stale = V.grant_event(B, "G-stale", "read", "res1", {}, s["policy_version"], s["epoch"], CLOCK[0], CLOCK[0] + 1000)
check("CAS fails on an old root, an old version or an old epoch",
      not ch_b.cas(bytes.fromhex(before["root"]), snap.version, stale)[0] and not ch_b.cas(snap.root, before["version"], stale)[0]
      and not ch_b.cas(snap.root, snap.version, stale, expected_epoch=snap.epoch + 1)[0] and ch_b.snapshot().root == snap.root)

print("\n== Phase IV: verification and authorization")
sid = login(A).sid
writes = V.protected.get("res1", 0)
d = go(request(A, sid, "write"))
check("all predicates hold: accepted, and the protected resource acts", d.accepted and V.protected["res1"] == writes + 1 and all(v for _, v in d.accept_terms()), d.resource)
check("the accept terms are those of Accept(Q, pi_D)", [n.split("(")[0] for n, _ in d.accept_terms()] ==
      ["SessionValid", "DeviceProofValid", "Fresh", "Current", "not Revoked", "PolicyAllows"])
m = request(A, sid, "write")
go(m)
writes = V.protected["res1"]
d = go(m)
check("a replayed request is rejected (Fresh, Current) and the resource does not act", failed(d, "Fresh") and failed(d, "Current") and V.protected["res1"] == writes and d.resource == "")
d = go(request(A, sid, key=secrets.token_bytes(32)))
check("SESSION HIJACKING: a stolen valid sid without the factors is rejected: DeviceProofValid only", d.failed() == ["DeviceProofValid"], d.reason)
d = go(request(B, sid, key=KEYS[B]))
check("SESSION HIJACKING: a stolen sid used by another enrolled device is rejected: SessionValid", failed(d, "SessionValid"))
old = V.issue_tuple(A)
go(request(A, sid))
check("a stale root is rejected: Current", failed(go(request(A, sid, t=old)), "Current"))
both = [request(A, sid), request(A, sid)]
out = []
th = [threading.Thread(target=lambda m=m: out.append(go(m).accepted)) for m in both]
[x.start() for x in th]
[x.join() for x in th]
check("two concurrent requests on the same state: exactly one accepted", sum(out) == 1, str(out))
(_, gx) = grant(A, "read", "res2")
sid = login(A).sid
check("the grant on res2 works", go(request(A, sid, "read", "res2")).accepted)
st = state(A)
r = V.append_event(V.revoke_event(A, gx, st["policy_version"], st["epoch"], CLOCK[0]))
check("revoking the grant advances the state and ends the session", r[0] == "committed" and r[2] == st["version"] + 1 and not V.sessions.check(sid, A)[0])
sid = login(A).sid
d = go(request(A, sid, "read", "res2"))
check("the revoked grant no longer authorizes", (not d.accepted) and ("Grant" in d.failed() or "NotRevoked" in d.failed()), d.reason)
s = state()
sid_b = login(B).sid
V.append_event(V.policy_event(s["policy_version"] + 1, s["epoch"], CLOCK[0]))
check("a policy change ends every session", not V.sessions.check(sid, A)[0] and not V.sessions.check(sid_b, B)[0])
sid = login(A).sid
check("grants of the old policy version are refused: PolicyAllows", failed(go(request(A, sid)), "PolicyAllows"))
grant(A)
sid = login(A).sid
check("a grant under the new policy works", go(request(A, sid)).accepted)
s = state()
V.append_event(V.revoke_event(A, "*", s["policy_version"], s["epoch"], CLOCK[0]))
check("a revoked device gets no new session: NotRevoked", failed(login(A), "NotRevoked"))
check("and its requests are rejected", failed(go(request(A, sid)), "NotRevoked"))
check("the other device is not affected", login(B).accepted)
check("every history chain verifies from its R_0", all(V.verify_chain(i) for i in (SYSTEM, A, B)))

print(f"\n== {sum(results)} of {len(results)} checks passed")
sys.exit(0 if all(results) else 1)
