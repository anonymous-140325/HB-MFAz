"""Historical access-grant commitment (authorization history).

    R_0     = H("HB-MFAz/genesis/v1" || ID_C || e_0)
    R_{j+1} = H("HB-MFAz/history/v1" || R_j || Encode(T_j))

T_j = (ID_C, ID_G, op, res, scope, policyVersion, e, t_start, t_end, status, ID_V), stored as a dict with exactly these keys.
status: "active" (a grant), "revoked" (a grant ID_G, or the whole device with ID_G = "*"), "epoch" (e becomes the new epoch),
        "policy" (policyVersion becomes the new policy version), "access" (the verifier records an accepted request).
The verifier creates every event: ID_V is its identifier, and its signature covers the canonical encoding of T_j.
"""
from . import crypto
from .canon import H, enc

NEXT = "HB-MFAz/history/v1"
GENESIS = "HB-MFAz/genesis/v1"
EVENT_DOMAIN = "HB-MFAz/T/v1"

FIELDS = ("id_d", "id_g", "op", "res", "scope", "policy_version", "epoch", "t_start", "t_end", "status", "id_v")
STATUSES = ("active", "revoked", "epoch", "policy", "access")

class EventError(ValueError):
    pass

def make_event(id_d, id_g, op, res, scope, policy_version, epoch, t_start, t_end, status, id_v) -> dict:
    return {"id_d": id_d, "id_g": id_g, "op": op, "res": res, "scope": dict(scope), "policy_version": policy_version,
            "epoch": epoch, "t_start": t_start, "t_end": t_end, "status": status, "id_v": id_v}

def check_schema(T) -> None:
    """Rejects anything that is not exactly the T_j schema (extra/missing keys, wrong types)."""
    if not isinstance(T, dict) or set(T) != set(FIELDS):
        raise EventError("event does not have exactly the T_j fields")
    ints = ("id_d", "policy_version", "epoch", "t_start", "t_end")
    strs = ("id_g", "op", "res", "status", "id_v")
    for k in ints:
        if isinstance(T[k], bool) or not isinstance(T[k], int) or T[k] < 0:
            raise EventError(f"{k} must be a non-negative integer")
    for k in strs:
        if not isinstance(T[k], str) or not T[k]:
            raise EventError(f"{k} must be a non-empty string")
    if not isinstance(T["scope"], dict) or not all(isinstance(a, str) and isinstance(b, str) for a, b in T["scope"].items()):
        raise EventError("scope must be a dict of strings")
    if T["status"] not in STATUSES:
        raise EventError(f"unknown status {T['status']!r}")

def event_bytes(T: dict) -> bytes:
    check_schema(T)
    return enc([EVENT_DOMAIN, T])

def sign_event(verifier_priv, T: dict) -> dict:
    return {"T": T, "sig": crypto.sign(verifier_priv, event_bytes(T)).hex()}

def verify_event(verifier_pk: bytes, signed: dict) -> bool:
    try:
        return crypto.verify(verifier_pk, bytes.fromhex(signed["sig"]), event_bytes(signed["T"]))
    except (KeyError, ValueError, EventError):
        return False

def genesis_root(id_d: int, e0: int = 0) -> bytes:
    """R_0 of the chain of device ID_C that starts in epoch e_0 (ID_C = 0: the chain of the system-wide events)."""
    return H(GENESIS, id_d, e0)

def next_root(R_j: bytes, T: dict) -> bytes:
    return H(NEXT, R_j, event_bytes(T))

def verify_chain(id_d: int, e0: int, signed_events, expected_root: bytes, verifier_pk: bytes) -> bool:
    """Recomputes the root from the genesis and checks the verifier's signature on every event. A hash chain alone only shows
    consistency with a trusted current root: expected_root must come from the authoritative state."""
    R = genesis_root(id_d, e0)
    for s in signed_events:
        if not verify_event(verifier_pk, s):
            return False
        R = next_root(R, s["T"])
    return R == expected_root
