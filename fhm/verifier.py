"""Verifier side: registration (Algorithm 1), session establishment (Phase II), create, validate and append an authorization event
(Algorithm 2), verify and authorize a request (Algorithm 4), commit a state transition with compare-and-swap.

Accept(Q, pi_D) = SessionValid(sid, ID_D) and DeviceProofValid(Q, pi_D) and Fresh(n) and Current(R_j, e, v_j)
                  and not Revoked(ID_D, op, res, e) and PolicyAllows(ID_D, op, res, ctx, e)
Each predicate is evaluated and reported, so a rejected request shows exactly which one failed. The first failure in the order of
Algorithm 4 is the reason; the nonce is consumed only when every check passed.
"""
import os
import threading
from dataclasses import dataclass, field

from . import crypto, history
from .canon import H
from .history import EventError
from .protocol import MalformedRequest, q_bytes, session_message, transaction_message, validate_request, validate_session_request
from .session import DEFAULT_TTL_MS, SessionStore
from .state import StateService

NONCE_TTL_MS = 30_000
ACCEPT_TERMS = (("SessionValid(sid, ID_D)", ("SessionValid",)),
                ("DeviceProofValid(Q, pi_D)", ("DeviceProofValid",)),
                ("Fresh(n)", ("Fresh",)),
                ("Current(R_j, e, v_j)", ("Current",)),
                ("not Revoked(ID_D, op, res, e)", ("NotRevoked",)),
                ("PolicyAllows(ID_D, op, res, ctx, e)", ("Grant", "PolicyAllows")))
CHECKS = ("Wellformed", "SessionValid", "Audience", "Fresh", "DeviceProofValid", "Current", "Grant", "NotRevoked", "PolicyAllows")
SESSION_CHECKS = ("Wellformed", "Audience", "Fresh", "DeviceProofValid", "NotRevoked")

ADMIN_POLICY = {"ops": ("read", "write"), "res": ("res*",), "admin": True}

@dataclass
class Decision:
    accepted: bool
    reason: str = ""
    checks: dict = field(default_factory=dict)
    new_root: str = ""
    new_version: int = -1
    resource: str = ""
    sid: str = ""
    ttl_ms: int = 0

    def failed(self):
        return [k for k, (ok, _) in self.checks.items() if not ok]

    def accept_terms(self):
        """[(term of Accept, True/False)]; a term whose check was not evaluated counts as False."""
        return [(name, all(self.checks.get(k, (False, ""))[0] for k in keys)) for name, keys in ACCEPT_TERMS]

class Verifier:
    def __init__(self, verifier_id: str, state: StateService = None, clock=None, session_ttl_ms: int = DEFAULT_TTL_MS,
                 admin_policy: dict = None):
        self.id = verifier_id
        self.state = state or StateService(verifier_id)
        self.clock = clock or (lambda: __import__("time").time_ns() // 1_000_000)
        self.devices = {}
        self.admin_policy = dict(ADMIN_POLICY if admin_policy is None else admin_policy)
        self.sessions = SessionStore(lambda: self.clock(), session_ttl_ms)
        self._nonces = {}
        self._auth_nonces = {}
        self._nlock = threading.Lock()
        self.protected = {}
        self._priv, self.pk = crypto.new_keypair()

    def register_device(self, record: dict):
        """Registers ID_D, the verification material (the MAC key K_auth), the helper data and the enrollment epoch e0."""
        self.devices[record["id_d"]] = {"k_auth": record["k_auth"], "helper": record["helper"], "e0": self.state.snapshot().epoch}
        self.sessions.invalidate(record["id_d"], "invalidated (device registered again)")

    def helper_hex(self, id_d: int):
        """The public helper data P_FE registered for id_d (hex), which the verifier sends with every challenge so the device can run Rep.
        None for unknown devices and for records without helper data."""
        dev = self.devices.get(id_d)
        return None if dev is None else (dev["helper"] or {}).get("helper")

    def _new_nonce(self, table, id_d):
        n = os.urandom(16).hex()
        with self._nlock:
            table[n] = {"id_d": id_d, "id_v": self.id, "expires": self.clock() + NONCE_TTL_MS, "used": False}
        return n

    def _fresh(self, n, id_d, table=None):
        r = (self._nonces if table is None else table).get(n)
        if r is None:
            return False, "nonce was never issued"
        if r["id_d"] != id_d or r["id_v"] != self.id:
            return False, "nonce was issued for another device / verifier"
        if r["used"]:
            return False, "nonce already consumed (replay)"
        if self.clock() >= r["expires"]:
            return False, "nonce expired"
        return True, "outstanding and unexpired"

    def _consume(self, n, id_d, table=None) -> bool:
        table = self._nonces if table is None else table
        with self._nlock:
            ok, _ = self._fresh(n, id_d, table)
            if ok:
                table[n]["used"] = True
            return ok

    def issue_auth_challenge(self, id_d: int):
        """Fresh nonce for an authentication exchange. None for unknown devices."""
        if id_d not in self.devices:
            return None
        return {"n": self._new_nonce(self._auth_nonces, id_d), "id_v": self.id}

    def establish_session(self, msg) -> Decision:
        """Two-factor authentication exchange: a valid pi_A (needs PSK and PUF key) over a fresh nonce creates a session. No grant is
        created or checked here, and nothing is written into the history."""
        d = Decision(False)
        c = d.checks

        def add(name, ok, detail=""):
            c[name] = (bool(ok), detail)

        try:
            validate_session_request(msg)
        except MalformedRequest as e:
            add("Wellformed", False, str(e))
            d.reason = f"Wellformed: {e}"
            return d
        add("Wellformed", True, "canonical encoding")
        id_d = msg["id_d"]
        dev = self.devices.get(id_d)
        add("Audience", msg["id_v"] == self.id, f"ID_V={msg['id_v']!r}, this verifier is {self.id!r}")
        add("Fresh", *self._fresh(msg["n"], id_d, self._auth_nonces))
        if dev is None:
            add("DeviceProofValid", False, "unknown device")
        else:
            add("DeviceProofValid", crypto.mac_verify(dev["k_auth"], bytes.fromhex(msg["proof"]), session_message(msg)),
                "HMAC-SHA256 under K_auth (PSK + PUF key)")
        revoked = id_d in self.state.snapshot().revoked_devices
        add("NotRevoked", not revoked, "device revoked" if revoked else "not revoked")
        bad = [k for k in SESSION_CHECKS if not c[k][0]]
        if bad:
            d.reason = f"{bad[0]}: {c[bad[0]][1]}"
            return d
        if not self._consume(msg["n"], id_d, self._auth_nonces):
            add("Fresh", False, "nonce consumption failed (concurrent replay)")
            d.reason = "Fresh: nonce consumption failed"
            return d
        d.sid, d.ttl_ms = self.sessions.create(id_d), self.sessions.ttl_ms
        d.accepted, d.reason = True, "session established"
        return d

    def issue_tuple(self, id_d: int):
        """Fresh nonce n bound to this device and this verifier, plus the expected root and epoch. None for unknown devices."""
        if id_d not in self.devices:
            return None
        n = self._new_nonce(self._nonces, id_d)
        s = self.state.snapshot()
        return {"n": n, "r_j": s.root.hex(), "e": s.epoch, "id_v": self.id}

    def _event(self, id_d, id_g, op, res, scope, policy_version, epoch, t_start, t_end, status) -> dict:
        return history.sign_event(self._priv, history.make_event(id_d, id_g, op, res, scope, policy_version, epoch, t_start, t_end,
                                                                 status, self.id))

    def grant_event(self, id_d, id_g, op, res, scope, policy_version, epoch, t_start, t_end) -> dict:
        return self._event(id_d, id_g, op, res, scope, policy_version, epoch, t_start, t_end, "active")

    def revoke_event(self, id_d, id_g, policy_version, epoch, now) -> dict:
        """id_g = "*" revokes the whole device."""
        return self._event(id_d, id_g, "*", "*", {}, policy_version, epoch, now, now, "revoked")

    def epoch_event(self, epoch, policy_version, now) -> dict:
        return self._event(0, "epoch", "*", "*", {}, policy_version, epoch, now, now, "epoch")

    def policy_event(self, policy_version, epoch, now) -> dict:
        return self._event(0, "policy", "*", "*", {}, policy_version, epoch, now, now, "policy")

    def append_event(self, signed: dict, max_retries: int = 3):
        """Validates the event (authenticity, administrative policy, schema, epoch, policy version), then commits it with CAS. On a CAS conflict the state
        is reloaded and the event is validated again. Returns ("committed", root_hex, v) or ("rejected", reason, -1) / ("conflict", ...).
        A committed privilege change ends the affected sessions."""
        for _ in range(max_retries):
            s = self.state.snapshot()
            try:
                T = signed["T"]
                history.check_schema(T)
            except (KeyError, TypeError, EventError) as e:
                return "rejected", f"malformed event: {e}", -1
            if T["id_v"] != self.id:
                return "rejected", f"event of another verifier ({T['id_v']!r})", -1
            if not history.verify_event(self.pk, signed):
                return "rejected", "event signature invalid", -1
            why = self._check_authority(T, s) or self._validate_event(T, s)
            if why:
                return "rejected", why, -1
            ok, root, v = self.state.cas(s.root, s.version, signed, expected_epoch=s.epoch)
            if ok:
                if T["status"] in ("active", "revoked"):
                    self.sessions.invalidate(T["id_d"])
                elif T["status"] in ("epoch", "policy"):
                    self.sessions.invalidate(None)
                return "committed", root.hex(), v
        return "conflict", "state kept changing; reload and retry", -1

    def _check_authority(self, T, s) -> str:
        """Does the administrative policy allow the change the event makes?"""
        p, st = self.admin_policy, T["status"]
        if st == "access":
            return "access events are recorded by Phase IV only"
        if st in ("epoch", "policy"):
            return "" if p["admin"] else f"the administrative policy does not allow changing the {st}"
        if st == "revoked":
            if T["id_g"] == "*":
                return "" if p["admin"] else "the administrative policy does not allow revoking a whole device"
            T = s.grants.get(T["id_g"], T)
        if not any(a in ("*", T["op"]) for a in p["ops"]):
            return f"no authority over operation {T['op']!r}"
        if not any(_res_match(a, T["res"]) for a in p["res"]):
            return f"no authority over resource {T['res']!r}"
        return ""

    def _validate_event(self, T, s):
        st = T["status"]
        if st in ("active", "revoked", "access") and T["id_d"] not in self.devices:
            return "unknown device"
        if st != "epoch" and T["epoch"] != s.epoch:
            return f"event epoch {T['epoch']} is not the current epoch {s.epoch}"
        if st == "active":
            if T["t_end"] <= T["t_start"]:
                return "validity interval is empty"
            if T["policy_version"] != s.policy_version:
                return f"grant is for policy v{T['policy_version']}, current is v{s.policy_version}"
            if T["id_g"] in s.grants:
                return "grant id already used"
        elif st == "revoked":
            if T["id_g"] != "*" and T["id_g"] not in s.grants:
                return "unknown grant"
        elif st == "epoch":
            if T["epoch"] != s.epoch + 1:
                return f"epoch must advance by one (current {s.epoch})"
        elif st == "policy":
            if T["policy_version"] != s.policy_version + 1:
                return f"policy version must advance by one (current v{s.policy_version})"
        return ""

    def authorize(self, msg, record_access: bool = False) -> Decision:
        d = Decision(False)
        c = d.checks

        def add(name, ok, detail=""):
            c[name] = (bool(ok), detail)
            return ok

        try:
            validate_request(msg)
        except MalformedRequest as e:
            add("Wellformed", False, str(e))
            d.reason = f"Wellformed: {e}"
            return d
        add("Wellformed", True, "canonical encoding")
        q = {k: msg[k] for k in ("id_d", "sid", "op", "res", "ctx", "e", "n", "r_j", "id_v")}
        dev = self.devices.get(q["id_d"])

        add("SessionValid", *self.sessions.check(q["sid"], q["id_d"]))

        add("Audience", q["id_v"] == self.id, f"Q.ID_v={q['id_v']!r}, this verifier is {self.id!r}")
        add("Fresh", *self._fresh(q["n"], q["id_d"]))

        if dev is None:
            add("DeviceProofValid", False, "unknown device")
        else:
            add("DeviceProofValid", crypto.mac_verify(dev["k_auth"], bytes.fromhex(msg["proof"]), transaction_message(q)),
                "HMAC-SHA256 over the exact tuple Q")

        s = self.state.snapshot()
        cur = q["r_j"] == s.root.hex() and q["e"] == s.epoch
        add("Current", cur, f"Q.R_j {'=' if q['r_j'] == s.root.hex() else '!='} current root, Q.e={q['e']} vs current e={s.epoch}")

        grant = self._find_grant(q, s) if dev is not None else None
        add("Grant", grant is not None, f"grant {grant['id_g']}" if grant else "no active in-date grant covers this op/res/ctx in this epoch")

        revoked = q["id_d"] in s.revoked_devices or (grant is not None and grant["id_g"] in s.revoked_grants)
        add("NotRevoked", not revoked, "device or grant revoked" if revoked else "not revoked")
        pol = grant is not None and grant["policy_version"] == s.policy_version
        add("PolicyAllows", pol, f"grant policy v{grant['policy_version']} vs current v{s.policy_version}" if grant else "no grant")

        bad = [k for k in CHECKS if not c[k][0]]
        if bad:
            d.reason = f"{bad[0]}: {c[bad[0]][1]}"
            return d
        if not self._consume(q["n"], q["id_d"]):
            add("Fresh", False, "nonce consumption failed (concurrent replay)")
            d.reason = "Fresh: nonce consumption failed"
            return d
        d.accepted = True
        d.new_root, d.new_version = s.root.hex(), s.version
        if record_access:
            T = history.make_event(q["id_d"], grant["id_g"], q["op"], q["res"], {"proof": H(q_bytes(q), bytes.fromhex(msg["proof"])).hex()[:32]},
                                   s.policy_version, s.epoch, self.clock(), self.clock(), "access", self.id)
            ok, root, v = self.state.cas(bytes.fromhex(q["r_j"]), s.version, history.sign_event(self._priv, T), expected_epoch=s.epoch)
            if not ok:
                d.accepted = False
                d.reason = "Conflict: the state changed while committing; reload the state and retry"
                add("Commit", False, "CAS failed")
                return d
            d.new_root, d.new_version = root.hex(), v
            add("Commit", True, f"R_j+1 committed (v{v})")
        d.resource = self._enforce(q["op"], q["res"])
        d.reason = "accepted"
        return d

    def _enforce(self, op: str, res: str) -> str:
        """A stand-in protected resource: reached only through an accepted request. It counts the writes."""
        if op == "write":
            self.protected[res] = self.protected.get(res, 0) + 1
        return f"{res}: {op} done (writes so far: {self.protected.get(res, 0)})"

    def _find_grant(self, q, s):
        now = self.clock()
        best = None
        for g in s.grants.values():
            if g["id_d"] != q["id_d"] or g["epoch"] != q["e"] or g["id_g"] in s.revoked_grants:
                continue
            if not (g["t_start"] <= now < g["t_end"]):
                continue
            if g["op"] not in ("*", q["op"]) or not _res_match(g["res"], q["res"]):
                continue
            if any(q["ctx"].get(k) != v for k, v in g["scope"].items()):
                continue
            best = g if best is None or g["t_end"] > best["t_end"] else best
        return best

def _res_match(pattern: str, res: str) -> bool:
    return pattern == "*" or pattern == res or (pattern.endswith("*") and res.startswith(pattern[:-1]))
