"""Tests of the two-factor key schedule (PSK + PUF key) against the verifier. No network, no board, no dataset: the factors are random.
Run from the repository root:  python server\\test_psk.py
"""
import hashlib
import hmac
import json
import os
import secrets
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))
from fhm import crypto
from fhm.protocol import session_message, transaction_message
from state_perdevice import PerDeviceVerifier

results = []

def check(name, cond, detail=""):
    results.append(bool(cond))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"   [{detail}]" if detail else ""))

def tlv(tag, body):
    return tag + struct.pack(">I", len(body)) + body

def by_hand(psk, puf, id_d):
    """The key schedule written out from the equations with hashlib/hmac only (no fhm code, no HKDF library)."""
    mix = hashlib.sha256(tlv(b"l", tlv(b"s", b"FH-MFAz/factor/v1") + tlv(b"b", psk) + tlv(b"b", puf))).digest()
    prk = hmac.new(b"FH-MFAz/salt/v1", mix, hashlib.sha256).digest()
    info = tlv(b"l", tlv(b"s", b"FH-MFAz/request-auth/v1") + tlv(b"i", str(id_d).encode()))
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()

ID, OTHER = 2001, 2002
psk, puf = secrets.token_bytes(32), secrets.token_bytes(32)
k = crypto.auth_key(psk, puf, ID)

print("== 1. key schedule")
check("auth_key equals the equations computed by hand (20 random inputs)",
      all(crypto.auth_key(a, b, i) == by_hand(a, b, i)
          for a, b, i in ((secrets.token_bytes(32), secrets.token_bytes(32), secrets.randbelow(2**31)) for _ in range(20))))
check("another PSK gives another K_auth", crypto.auth_key(secrets.token_bytes(32), puf, ID) != k)
check("another PUF key gives another K_auth", crypto.auth_key(psk, secrets.token_bytes(32), ID) != k)
check("another device id gives another K_auth", crypto.auth_key(psk, puf, OTHER) != k)
check("swapping the two factors gives another K_auth", crypto.auth_key(puf, psk, ID) != k)
for bad in (b"", psk[:31], psk + b"x", "a" * 32):
    try:
        crypto.auth_key(bad, puf, ID)
        check(f"a PSK of wrong length or type is refused ({type(bad).__name__}, {len(bad)})", False)
    except ValueError:
        check(f"a PSK of wrong length or type is refused ({type(bad).__name__}, {len(bad)})", True)

print("\n== 2. the verifier, which holds only K_auth")
V = PerDeviceVerifier("gw-A")
record = {"id_d": ID, "k_auth": k, "helper": {}}
V.register_device(record)
check("a record without helper data: the verifier has none to send", V.helper_hex(ID) is None)
P_FE = secrets.token_bytes(160).hex()
V.register_device({**record, "helper": {"helper": P_FE}})
check("the verifier returns the registered helper data P_FE (it sends it with every challenge and tuple)", V.helper_hex(ID) == P_FE)
check("an unknown device has no helper data", V.helper_hex(ID + 1) is None)
s = V.device_state(ID)
now = int(time.time() * 1000)
V.append_event(V.grant_event(ID, "G1", "read", "res1", {}, s["policy_version"], s["epoch"], now, now + 600_000))
seen = []

def login(key):
    c = V.issue_auth_challenge(ID)
    a = {"id_d": ID, "n": c["n"], "id_v": c["id_v"]}
    msg = {**a, "proof": crypto.mac(key, session_message(a)).hex()}
    seen.extend([json.dumps(c), json.dumps(msg), session_message(a).hex()])
    return V.establish_session(msg)

s1 = login(k)
check("both factors correct: a session is established", s1.accepted, s1.reason)
SID = s1.sid

def attempt(key):
    t = V.issue_tuple(ID)
    q = {"id_d": ID, "sid": SID, "op": "read", "res": "res1", "ctx": {}, "e": t["e"], "n": t["n"], "r_j": t["r_j"], "id_v": t["id_v"]}
    msg = {**q, "proof": crypto.mac(key, transaction_message(q)).hex()}
    seen.extend([json.dumps(t), json.dumps(msg), transaction_message(q).hex()])
    return V.authorize(msg, record_access=True)

d = attempt(k)
check("both factors correct: accepted", d.accepted, d.reason)

def rejected(name, key):
    d = attempt(key)
    check(name, (not d.accepted) and d.failed() == ["DeviceProofValid"], d.reason)
    d = login(key)
    check(name + " - and no session", (not d.accepted) and d.failed() == ["DeviceProofValid"], d.reason)

rejected("wrong PSK, correct PUF key (a stolen or cloned board without the PSK): rejected", crypto.auth_key(secrets.token_bytes(32), puf, ID))
rejected("correct PSK, wrong PUF key (the PSK copied to another chip): rejected", crypto.auth_key(psk, secrets.token_bytes(32), ID))
rejected("the PSK alone used as the MAC key: rejected", psk)
rejected("the PUF key alone used as the MAC key: rejected", puf)
check("still accepted afterwards with both factors", attempt(k).accepted)

print("\n== 3. what travels")
wire = "".join(seen) + json.dumps({"id_d": ID, "k_auth": k.hex(), "helper": {}})
check("the PSK is in no tuple, request or registration message", psk.hex() not in wire)
check("the PUF key is in no tuple, request or registration message", puf.hex() not in wire)
check("K_auth is in no tuple or access request (only in the registration)", k.hex() not in "".join(seen))

print(f"\n== {sum(results)} of {len(results)} checks passed")
sys.exit(0 if all(results) else 1)
