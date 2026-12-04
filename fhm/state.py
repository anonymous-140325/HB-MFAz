"""Authoritative state service: the current history root R_j with its version v_j, and linearizable compare-and-swap.

Gateways never keep their own copy of the state: every accept/commit goes through this one object (one lock = linearizable CAS).
Derived facts (epoch, policy version, grants, revocations) are folded from the events as they are committed.
"""
import threading
from dataclasses import dataclass, field

from . import history

@dataclass
class Snapshot:
    root: bytes
    version: int
    epoch: int
    policy_version: int
    grants: dict = field(default_factory=dict)
    revoked_grants: set = field(default_factory=set)
    revoked_devices: set = field(default_factory=set)

class StateService:
    def __init__(self, verifier_id: str, id_d: int = 0, e0: int = 0):
        self.verifier_id = verifier_id
        self.id_d, self.e0 = id_d, e0
        self._lock = threading.Lock()
        self._root = history.genesis_root(id_d, e0)
        self._v = 0
        self._epoch = e0
        self._policy = 1
        self._grants, self._rg, self._rd = {}, set(), set()
        self.log = []

    def snapshot(self) -> Snapshot:
        with self._lock:
            return Snapshot(self._root, self._v, self._epoch, self._policy, dict(self._grants), set(self._rg), set(self._rd))

    def cas(self, expected_root: bytes, expected_v: int, signed_event: dict, expected_epoch: int = None):
        """Compare-and-swap: R_{j+1} = H(history || R_j || T); commit only if the state is still (R_j, e_j, v_j).
        Returns (True, new_root, new_version) or (False, current_root, current_version) on a conflict."""
        T = signed_event["T"]
        with self._lock:
            if self._root != expected_root or self._v != expected_v or (expected_epoch is not None and self._epoch != expected_epoch):
                return False, self._root, self._v
            self._root = history.next_root(self._root, T)
            self._v += 1
            self._fold(T)
            self.log.append(signed_event)
            return True, self._root, self._v

    def _fold(self, T):
        st = T["status"]
        if st == "active":
            self._grants[T["id_g"]] = T
        elif st == "revoked":
            if T["id_g"] == "*":
                self._rd.add(T["id_d"])
            else:
                self._rg.add(T["id_g"])
        elif st == "epoch":
            self._epoch = T["epoch"]
        elif st == "policy":
            self._policy = T["policy_version"]
