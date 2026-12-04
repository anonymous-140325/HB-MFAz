"""Per-DEVICE history chains.

Every registered device has its OWN chain (R_j^D, v_j^D): only grants, revocations and accepted accesses of that device go into it, and Q
commits to that device's root.
  * a request of board A never changes the root board B has to present, and A and B never race each other (concurrency conflicts are only
    between requests of the same device, e.g. two gateways);
  * epoch and policy events are SYSTEM-WIDE: they go into a reference chain "system" (id 0) and are applied to every device chain; a device
    registered later gets the system events replayed first, so every chain has the same epoch and policy version;
  * the checks are those of fhm.verifier.Verifier (Algorithm 4) and the compare-and-swap is that of fhm.state.StateService: the verifier
    works on the chain of the device that the request / event is about (thread-local context), so no check is implemented twice;
  * sessions (Phase II) belong to the verifier, not to a chain: a session is bound to one device and creating it writes no history.
"""
import os
import sys
import threading
from contextlib import contextmanager

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from fhm import history
from fhm.state import StateService
from fhm.verifier import Verifier

SYSTEM = 0
SYSTEM_STATUSES = ("epoch", "policy")

class PerDeviceState:
    """One StateService per device plus the system chain. chain(id) of an unknown device returns the system chain (read only in practice:
    the verifier rejects unknown devices before it ever commits)."""

    def __init__(self, verifier_id: str):
        self.verifier_id = verifier_id
        self._lock = threading.Lock()
        self._chains = {SYSTEM: StateService(self._name(SYSTEM))}

    def _name(self, id_d):
        return f"{self.verifier_id}/system" if id_d == SYSTEM else f"{self.verifier_id}/device/{id_d}"

    def chain(self, id_d) -> StateService:
        return self._chains.get(id_d, self._chains[SYSTEM])

    def create(self, id_d: int) -> StateService:
        """Chain for a newly registered device: genesis of its own, then the system events replayed so that epoch/policy match."""
        with self._lock:
            if id_d not in self._chains:
                ch = StateService(self._name(id_d), id_d=id_d, e0=0)
                for ev in self._chains[SYSTEM].log:
                    s = ch.snapshot()
                    ch.cas(s.root, s.version, ev)
                self._chains[id_d] = ch
            return self._chains[id_d]

    def ids(self):
        return [i for i in self._chains if i != SYSTEM]

class PerDeviceVerifier(Verifier):
    def __init__(self, verifier_id: str, clock=None, **options):
        self._pds = PerDeviceState(verifier_id)
        self._tl = threading.local()
        self._sys_lock = threading.Lock()
        super().__init__(verifier_id, state=None, clock=clock, **options)

    @property
    def state(self):
        return self._pds.chain(getattr(self._tl, "dev", SYSTEM))

    @state.setter
    def state(self, _value):
        pass

    @contextmanager
    def _on(self, id_d):
        old = getattr(self._tl, "dev", SYSTEM)
        try:
            self._tl.dev = id_d if id_d in self._pds._chains else SYSTEM
        except TypeError:
            self._tl.dev = SYSTEM
        try:
            yield
        finally:
            self._tl.dev = old

    def register_device(self, record: dict):
        id_d = record["id_d"]
        self._pds.create(id_d)
        with self._on(id_d):
            super().register_device(record)

    def establish_session(self, msg):
        id_d = msg.get("id_d") if isinstance(msg, dict) else None
        with self._on(id_d if isinstance(id_d, int) else SYSTEM):
            return super().establish_session(msg)

    def issue_tuple(self, id_d: int):
        with self._on(id_d):
            return super().issue_tuple(id_d)

    def append_event(self, signed: dict, max_retries: int = 3):
        try:
            T = signed["T"]
            status, id_d = T["status"], T["id_d"]
        except (KeyError, TypeError):
            return super().append_event(signed, max_retries)
        if status in SYSTEM_STATUSES:
            return self._append_system(signed, max_retries)
        with self._on(id_d):
            return super().append_event(signed, max_retries)

    def _append_system(self, signed, max_retries):
        """Epoch / policy event: validated and committed on the system chain, then applied to every device chain."""
        with self._sys_lock:
            with self._on(SYSTEM):
                res = super().append_event(signed, max_retries)
            if res[0] != "committed":
                return res
            for id_d in self._pds.ids():
                with self._on(id_d):
                    r = super().append_event(signed, max_retries)
                    if r[0] != "committed":
                        return "conflict", f"system event could not be applied to device {id_d}: {r[1]}", -1
            return res

    def authorize(self, msg, record_access: bool = False):
        id_d = msg.get("id_d") if isinstance(msg, dict) else None
        with self._on(id_d if isinstance(id_d, int) else SYSTEM):
            return super().authorize(msg, record_access)

    def device_state(self, id_d):
        s = self._pds.chain(id_d).snapshot()
        return {"id_d": id_d, "root": s.root.hex(), "version": s.version, "epoch": s.epoch, "policy_version": s.policy_version,
                "grants": [{k: g[k] for k in ("id_g", "id_d", "op", "res")} for g in s.grants.values()],
                "revoked_grants": sorted(s.revoked_grants), "revoked_devices": sorted(s.revoked_devices)}

    def verify_chain(self, id_d):
        ch = self._pds.chain(id_d)
        s = ch.snapshot()
        return history.verify_chain(ch.id_d, ch.e0, list(ch.log), s.root, self.pk)
