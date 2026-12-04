"""Messages of the protocol and their canonical encodings. The firmware (fh_device.hpp) builds exactly the same bytes.

Phase II, session establishment (two-factor authentication exchange):
    A    = Encode(ID_D, n, ID_V)
    pi_A = HMAC_{K_auth}("FH-MFAz/session/v1" || A)
    wire: id_d, n, id_v, proof

Phase III, protected request:
    Q    = Encode(ID_D, sid, op, res, ctx, e, n, R_j, ID_V)
    pi_D = HMAC_{K_auth}("FH-MFAz/transaction/v1" || Q)
    wire: id_d, sid, op, res, ctx, e, n, r_j, id_v, proof      (ctx is part of Q: the proof covers it and the policy check reads it)

Encode is the canonical encoding of fhm.canon; "domain || X" is the encoded domain string followed by the bytes of X.
Hex fields must be lower-case and of the exact length, ctx must be a dict of strings, and no other fields are allowed: anything else
is refused as malformed / non-canonical.
"""
import re

from .canon import enc

SESSION_DOMAIN = "FH-MFAz/session/v1"
TRANSACTION_DOMAIN = "FH-MFAz/transaction/v1"
Q_FIELDS = ("id_d", "sid", "op", "res", "ctx", "e", "n", "r_j", "id_v")
A_FIELDS = ("id_d", "n", "id_v")
_HEX = {"sid": 32, "n": 32, "r_j": 64, "proof": 64}

class MalformedRequest(ValueError):
    pass

def q_bytes(q: dict) -> bytes:
    """Q = Encode(ID_D, sid, op, res, ctx, e, n, R_j, ID_V)."""
    return enc([q["id_d"], bytes.fromhex(q["sid"]), q["op"], q["res"], q["ctx"], q["e"], bytes.fromhex(q["n"]),
                bytes.fromhex(q["r_j"]), q["id_v"]])

def transaction_message(q: dict) -> bytes:
    """What pi_D authenticates: "FH-MFAz/transaction/v1" || Q."""
    return enc(TRANSACTION_DOMAIN) + q_bytes(q)

def a_bytes(a: dict) -> bytes:
    """A = Encode(ID_D, n, ID_V)."""
    return enc([a["id_d"], bytes.fromhex(a["n"]), a["id_v"]])

def session_message(a: dict) -> bytes:
    """What pi_A authenticates: "FH-MFAz/session/v1" || A."""
    return enc(SESSION_DOMAIN) + a_bytes(a)

def _check(msg, fields, ints, strings):
    if not isinstance(msg, dict) or set(msg) != set(fields) | {"proof"}:
        raise MalformedRequest("fields are not exactly the message + proof")
    for k in ints:
        if isinstance(msg[k], bool) or not isinstance(msg[k], int) or msg[k] < 0:
            raise MalformedRequest(f"{k} must be a non-negative integer")
    for k in strings:
        if not isinstance(msg[k], str) or not msg[k]:
            raise MalformedRequest(f"{k} must be a non-empty string")
    for k, n in _HEX.items():
        if k in msg and (not isinstance(msg[k], str) or not re.fullmatch(r"[0-9a-f]{%d}" % n, msg[k])):
            raise MalformedRequest(f"{k} must be {n} lower-case hex characters")

def validate_request(msg) -> dict:
    """Algorithm 4, step 1, for an access request. Returns msg when it is well formed."""
    _check(msg, Q_FIELDS, ("id_d", "e"), ("op", "res", "id_v"))
    if not isinstance(msg["ctx"], dict) or not all(isinstance(a, str) and isinstance(b, str) for a, b in msg["ctx"].items()):
        raise MalformedRequest("ctx must be a dict of strings")
    return msg

def validate_session_request(msg) -> dict:
    """The same for a session establishment message."""
    _check(msg, A_FIELDS, ("id_d",), ("id_v",))
    return msg
