"""Tests of the per-device chains (state_perdevice.PerDeviceVerifier). No network, no board: devices are simulated with random K_auth.
Run from the repository root:  python server\\test_perdevice.py
"""
import os
import secrets
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))
from fhm import crypto
from fhm.protocol import session_message, transaction_message
from state_perdevice import SYSTEM, PerDeviceVerifier

V = PerDeviceVerifier("gw-A")
KEYS = {}
results = []

def check(name, cond, detail=""):
    results.append(bool(cond))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"   [{detail}]" if detail else ""))

def now():
    return int(time.time() * 1000)

def reg(i):
    KEYS[i] = secrets.token_bytes(32)
    V.register_device({"id_d": i, "k_auth": KEYS[i], "helper": {}})

def grant(i, op="read", res="res1", gid=None):
    s = V.device_state(SYSTEM)
    return V.append_event(V.grant_event(i, gid or f"G{i}-{secrets.token_hex(3)}", op, res, {}, s["policy_version"], s["epoch"], now(), now() + 3_600_000))

SIDS = {}

def session(i):
    """The session of device i; a new authentication exchange when it has none that is still valid. A refused exchange (revoked
    device) keeps the old sid."""
    if not (i in SIDS and V.sessions.check(SIDS[i], i)[0]):
        c = V.issue_auth_challenge(i)
        a = {"id_d": i, "n": c["n"], "id_v": c["id_v"]}
        d = V.establish_session({**a, "proof": crypto.mac(KEYS[i], session_message(a)).hex()})
        if d.accepted:
            SIDS[i] = d.sid
    return SIDS.get(i, "0" * 32)

def mkreq(i, op="read", res="res1", t=None, key=None):
    t = t or V.issue_tuple(i)
    q = {"id_d": i, "sid": session(i), "op": op, "res": res, "ctx": {}, "e": t["e"], "n": t["n"], "r_j": t["r_j"], "id_v": t["id_v"]}
    return {**q, "proof": crypto.mac(key or KEYS[i], transaction_message(q)).hex()}

def go(msg):
    return V.authorize(msg, record_access=True)

A, B, C = 2001, 2002, 2003
print("== 1. every device has its own chain")
reg(A); reg(B)
grant(A); grant(B)
sa, sb = V.device_state(A), V.device_state(B)
check("both chains start at version 1 after their own grant (a shared chain would give 1 and 2)", sa["version"] == 1 and sb["version"] == 1, f"A v{sa['version']} B v{sb['version']}")
check("the roots differ", sa["root"] != sb["root"])
check("the tuple carries the device's own root", V.issue_tuple(A)["r_j"] == sa["root"] and V.issue_tuple(B)["r_j"] == sb["root"])

print("\n== 2. a request of A does not move B")
tB = V.issue_tuple(B)
dA = go(mkreq(A))
sa2, sb2 = V.device_state(A), V.device_state(B)
check("A's request is accepted", dA.accepted, dA.reason)
check("A's chain moved (version 2)", sa2["version"] == 2 and sa2["root"] != sa["root"])
check("B's chain did not move", sb2["version"] == 1 and sb2["root"] == sb["root"])
dB = go(mkreq(B, t=tB))
check("B's request built before A's request is still accepted (with one shared chain it fails with Current)", dB.accepted, dB.reason)

print("\n== 3. inside one device the history still binds the request (T9 / T4)")
t1 = V.issue_tuple(A)
m_old = mkreq(A, t=t1)
go(mkreq(A))
d_old = go(m_old)
check("a proof on A's previous root is rejected: Current", (not d_old.accepted) and "Current" in d_old.failed(), d_old.reason)
mx = mkreq(A)
mx["r_j"] = V.device_state(B)["root"]
d_x = go(mx)
check("B's root in A's request is rejected: Current", (not d_x.accepted) and "Current" in d_x.failed())
d_k = go(mkreq(A, key=KEYS[B]))
check("a proof made with B's key for A is rejected: DeviceProofValid", (not d_k.accepted) and "DeviceProofValid" in d_k.failed())
tA = V.issue_tuple(A)
d_n = go(mkreq(B, t=tA))
check("A's nonce used by B is rejected: Fresh", (not d_n.accepted) and "Fresh" in d_n.failed(), d_n.reason)

print("\n== 4. epoch and policy are system-wide")
va0, vb0 = V.device_state(A)["version"], V.device_state(B)["version"]
s = V.device_state(SYSTEM)
r = V.append_event(V.epoch_event(s["epoch"] + 1, s["policy_version"], now()))
check("the epoch event is committed", r[0] == "committed", str(r))
sa3, sb3, ss = V.device_state(A), V.device_state(B), V.device_state(SYSTEM)
check("every chain moved to epoch 1", sa3["epoch"] == 1 and sb3["epoch"] == 1 and ss["epoch"] == 1)
check("each device chain got exactly one more event", sa3["version"] == va0 + 1 and sb3["version"] == vb0 + 1)
dold = go(mkreq(A))
check("with the new epoch the old grant no longer covers a request: Grant", (not dold.accepted) and "Grant" in dold.failed(), dold.reason)
r_bad = V.append_event(V.epoch_event(5, s["policy_version"], now()))
check("an epoch that does not advance by one is refused", r_bad[0] == "rejected", str(r_bad))

print("\n== 5. a device registered later starts with the system history")
reg(C)
sc = V.device_state(C)
check("C joins at epoch 1 and the same policy version", sc["epoch"] == 1 and sc["policy_version"] == ss["policy_version"], f"epoch {sc['epoch']}")
check("C's chain has only the system event (version 1), none of A's or B's history", sc["version"] == 1 and sc["grants"] == [])
grant(C); grant(A); grant(B)
check("C, A and B are accepted again in epoch 1", all(go(mkreq(i)).accepted for i in (C, A, B)))

print("\n== 6. revocation is per device")
sA = V.device_state(A)
V.append_event(V.revoke_event(A, "*", sA["policy_version"], sA["epoch"], now()))
dr = go(mkreq(A))
check("the revoked device A is rejected: NotRevoked", (not dr.accepted) and "NotRevoked" in dr.failed(), dr.reason)
check("B and C are not affected", go(mkreq(B)).accepted and go(mkreq(C)).accepted)

print("\n== 7. chains verify")
check("system chain and every device chain recompute from their genesis, all signatures valid", all(V.verify_chain(i) for i in (SYSTEM, A, B, C)))
check("the genesis roots of the chains differ", len({V.device_state(i)["root"] for i in (A, B, C)}) == 3)

print("\n== 8. concurrency (T12)")
wins_same, wins_two = [], []
for _ in range(20):
    t1, t2 = V.issue_tuple(B), V.issue_tuple(B)
    m1, m2 = mkreq(B, t=t1), mkreq(B, t=t2)
    out = []
    th = [threading.Thread(target=lambda m=m: out.append(go(m).accepted)) for m in (m1, m2)]
    [x.start() for x in th]; [x.join() for x in th]
    wins_same.append(sum(out))
check("two requests for the SAME device on the same root: exactly one accepted, 20 of 20 rounds", wins_same == [1] * 20, str(sorted(set(wins_same))))
for _ in range(20):
    mb, mc = mkreq(B), mkreq(C)
    out = []
    th = [threading.Thread(target=lambda m=m: out.append(go(m).accepted)) for m in (mb, mc)]
    [x.start() for x in th]; [x.join() for x in th]
    wins_two.append(sum(out))
check("two requests for DIFFERENT devices at once: both accepted, 20 of 20 rounds", wins_two == [2] * 20, str(sorted(set(wins_two))))

print("\n== 9. unknown devices")
n_before = len(V._pds.ids())
du = go(mkreq(A, key=secrets.token_bytes(32)) | {"id_d": 9999})
check("a request for an unregistered id is rejected and creates no chain", (not du.accepted) and len(V._pds.ids()) == n_before)
check("a grant for an unregistered device is refused", grant(9999)[0] == "rejected")

print(f"\n== {sum(results)} of {len(results)} checks passed")
sys.exit(0 if all(results) else 1)
