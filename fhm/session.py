"""Server-side session records (Phase II). A session reference sid is created only after a two-factor authentication exchange, is bound
to one device and expires after a short, policy-defined lifetime. It grants nothing by itself: every protected request still needs its
own proof and passes every authorization check.

Lifecycle: active -> superseded (the device authenticated again: rotation)
                  -> invalidated (a privilege change: grant, revocation, epoch or policy event)
                  -> expired
"""
import os
import threading

PROFILE = "FH-MFAz/v1"
DEFAULT_TTL_MS = 300_000

class SessionStore:
    def __init__(self, clock, ttl_ms: int = DEFAULT_TTL_MS):
        self.clock = clock
        self.ttl_ms = ttl_ms
        self._lock = threading.Lock()
        self._sessions = {}

    def create(self, id_d: int) -> str:
        """A fresh sid for id_d; every earlier active session of the device is superseded."""
        sid = os.urandom(16).hex()
        now = self.clock()
        with self._lock:
            self._end(id_d, "superseded")
            self._sessions[sid] = {"id_d": id_d, "profile": PROFILE, "status": "active", "created": now, "expires": now + self.ttl_ms}
        return sid

    def check(self, sid: str, id_d: int):
        """SessionValid(sid, ID_D): the session exists, is bound to this device, is active and has not expired. -> (ok, detail)"""
        with self._lock:
            r = self._sessions.get(sid)
            if r is None:
                return False, "unknown session"
            if r["id_d"] != id_d:
                return False, "session is bound to another device"
            if r["status"] == "active" and self.clock() >= r["expires"]:
                r["status"] = "expired"
            if r["status"] != "active":
                return False, f"session {r['status']}"
            return True, "active and bound to this device"

    def invalidate(self, id_d=None, reason: str = "invalidated (privilege change)"):
        """Ends the active sessions of one device, or of every device (id_d=None: system-wide change)."""
        with self._lock:
            self._end(id_d, reason)

    def _end(self, id_d, status):
        for r in self._sessions.values():
            if r["status"] == "active" and (id_d is None or r["id_d"] == id_d):
                r["status"] = status

    def record(self, sid: str):
        with self._lock:
            r = self._sessions.get(sid)
            return dict(r) if r else None
