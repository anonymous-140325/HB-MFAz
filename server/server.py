"""Verifier server, with one history chain PER DEVICE (default http://127.0.0.1:8310, JSON over HTTP).

  GET  /health
  POST /register {id_d, k_auth, helper}  Algorithm 1, verifier part (sent by relay\\relay.py when the board enrolls)
  POST /grant   {id_d, id_g, op, res, scope, valid_ms}   Phase IV: the verifier creates a grant event, validates it (Algorithm 2) and
                                         commits it with compare-and-swap
  POST /revoke  {id_d, id_g}             Phase IV: the same for a revocation of grant id_g ("*" = the whole device)
  GET  /auth/<id_d>                      Phase II: fresh nonce for an authentication exchange, verifier id, and the device's helper data P_FE
  POST /session {id_d, n, id_v, proof}   Phase II: two-factor authentication -> session reference sid with a lifetime
  GET  /tuple/<id_d>                     Phase III: fresh nonce, epoch, THAT device's history root, verifier id, and the helper data P_FE
  POST /request {Q fields + proof}       Phase IV (Algorithm 4); an accepted request is recorded as an access event
  GET  /state                            epoch and policy version (system-wide) + per-device root and version;  ?id_d=N = full state of a device
  GET  /log?id_d=N                       that device's signed events (without id_d: the system events)
  GET  /verify_chain                     recomputes every chain from its genesis and checks all signatures
Environment: FH_SERVER_PORT, FH_SERVER_TIMINGS, FH_SESSION_TTL_S (session lifetime, default 300 s). State is in memory only (a restart empties it; register the boards again).
The enrollment, grant and revoke endpoints are not authenticated (no administrator login): this is a research prototype bound to localhost.
"""
import csv
import os
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from flask import Flask, jsonify, request

from state_perdevice import SYSTEM, PerDeviceVerifier
from fhm import history
from fhm.state import StateService

PORT = int(os.environ.get("FH_SERVER_PORT", "8310"))

SESSION_TTL_S = int(os.environ.get("FH_SESSION_TTL_S", "300"))

verifier = PerDeviceVerifier("gw-A", session_ttl_ms=SESSION_TTL_S * 1000)

_TLOG = os.environ.get("FH_SERVER_TIMINGS", os.path.join(os.path.dirname(HERE), "logs", "server_timings.csv"))
os.makedirs(os.path.dirname(_TLOG), exist_ok=True)
_new = not os.path.exists(_TLOG)
_tf = open(_TLOG, "a", newline="", encoding="utf-8")
_tw = csv.writer(_tf)
_tl = threading.Lock()
if _new:
    _tw.writerow(["time", "endpoint", "key", "id_d", "outcome", "core_ms", "handler_ms", "checks_ms", "sign_ms", "cas_ms", "other_ms"])
now = time.perf_counter

_step = threading.local()

def _timed(name, fn):
    def run(*a, **k):
        t = now()
        out = fn(*a, **k)
        setattr(_step, name, (now() - t) * 1e3)
        return out
    return run

def _mark_checks_end(fn):
    def run(*a, **k):
        out = fn(*a, **k)
        _step.checks_end = now()
        return out
    return run

history.sign_event = _timed("sign", history.sign_event)
StateService.cas = _timed("cas", StateService.cas)
verifier._consume = _mark_checks_end(verifier._consume)

def steps(c0, core_ms):
    """[checks, sign, cas, other] in ms for the authorize call that started at c0; None where a step did not run."""
    end = getattr(_step, "checks_end", None)
    checks = core_ms if end is None else (end - c0) * 1e3
    sign, cas = getattr(_step, "sign", None), getattr(_step, "cas", None)
    return [checks, sign, cas, core_ms - checks - (sign or 0.0) - (cas or 0.0)]

def rec(endpoint, key, id_d, outcome, core_ms, handler_ms, step_ms=(None, None, None, None)):
    with _tl:
        _tw.writerow([time.strftime("%Y-%m-%d %H:%M:%S"), endpoint, key, id_d, outcome, f"{core_ms:.4f}", f"{handler_ms:.4f}"]
                     + ["" if x is None else f"{x:.4f}" for x in step_ms])
        _tf.flush()

app = Flask(__name__)
app.json.sort_keys = False

def err(msg, code=400):
    return jsonify({"error": msg}), code

@app.get("/health")
def health():
    return jsonify({"ok": True, "verifier": verifier.id, "mode": "per-device chains"})

@app.post("/register")
def register():
    t0 = now()
    b = request.get_json(force=True)
    c0 = now()
    verifier.register_device({"id_d": int(b["id_d"]), "k_auth": bytes.fromhex(b["k_auth"]), "helper": b["helper"]})
    c1 = now()
    out = jsonify({"ok": True, "e0": verifier.devices[int(b["id_d"])]["e0"]})
    rec("register", str(b["helper"].get("helper", ""))[:8], int(b["id_d"]), "ok", (c1 - c0) * 1e3, (now() - t0) * 1e3)
    return out

def authorization_event(make):
    """Phase IV: make(b, system_state, now_ms) returns the event the verifier creates; it is then validated and committed."""
    t0 = now()
    try:
        b = request.get_json(force=True)
        _step.__dict__.clear()
        c0 = now()
        ev = make(b, verifier.device_state(SYSTEM), time.time_ns() // 1_000_000)
        status, a, v = verifier.append_event(ev)
        c1 = now()
    except Exception as e:
        rec("events", "", "", "error", 0.0, (now() - t0) * 1e3)
        return err(f"{type(e).__name__}: {e}")
    if status == "committed":
        result, code = {"status": status, "root": a, "version": v}, 200
    else:
        result, code = {"status": status, "reason": a, "version": v}, 409 if status == "conflict" else 422
    out = jsonify({"event": ev, "result": result}), code
    rec("events", ev["T"]["id_g"], ev["T"]["id_d"], status, (c1 - c0) * 1e3, (now() - t0) * 1e3,
        (None, getattr(_step, "sign", None), getattr(_step, "cas", None), None))
    return out

@app.post("/grant")
def grant():
    return authorization_event(lambda b, s, t: verifier.grant_event(
        int(b["id_d"]), b["id_g"], b["op"], b["res"], b.get("scope", {}), s["policy_version"], s["epoch"], t, t + int(b["valid_ms"])))

@app.post("/revoke")
def revoke():
    return authorization_event(lambda b, s, t: verifier.revoke_event(int(b["id_d"]), b["id_g"], s["policy_version"], s["epoch"], t))

@app.get("/auth/<int:id_d>")
def auth(id_d):
    t0 = now()
    t = verifier.issue_auth_challenge(id_d)
    c1 = now()
    if t and verifier.helper_hex(id_d):
        t = {**t, "helper": verifier.helper_hex(id_d)}
    out = jsonify(t) if t else err("unknown device", 404)
    rec("auth", t["n"][:8] if t else "", id_d, "ok" if t else "unknown", (c1 - t0) * 1e3, (now() - t0) * 1e3)
    return out

@app.post("/session")
def session():
    t0 = now()
    try:
        msg = request.get_json(force=True)
        _step.__dict__.clear()
        c0 = now()
        d = verifier.establish_session(msg)
        c1 = now()
    except Exception as e:
        rec("session", "", "", "error", 0.0, (now() - t0) * 1e3)
        return err(f"{type(e).__name__}: {e}")
    out = jsonify({"accepted": d.accepted, "reason": d.reason, "checks": {k: [ok, det] for k, (ok, det) in d.checks.items()},
                   "sid": d.sid, "ttl_s": d.ttl_ms // 1000})
    bad = d.failed()
    rec("session", str(msg.get("n", ""))[:8], msg.get("id_d", ""), "ACCEPT" if d.accepted else "REJECT:" + (bad[0] if bad else ""),
        (c1 - c0) * 1e3, (now() - t0) * 1e3, steps(c0, (c1 - c0) * 1e3))
    return out

@app.get("/tuple/<int:id_d>")
def tuple_(id_d):
    t0 = now()
    t = verifier.issue_tuple(id_d)
    c1 = now()
    if t and verifier.helper_hex(id_d):
        t = {**t, "helper": verifier.helper_hex(id_d)}
    out = jsonify(t) if t else err("unknown device", 404)
    rec("tuple", t["n"][:8] if t else "", id_d, "ok" if t else "unknown", (c1 - t0) * 1e3, (now() - t0) * 1e3)
    return out

@app.post("/request")
def req():
    t0 = now()
    msg = None
    try:
        msg = request.get_json(force=True)
        _step.__dict__.clear()
        c0 = now()
        d = verifier.authorize(msg, record_access=True)
        c1 = now()
    except Exception as e:
        rec("request", "", "", "error", 0.0, (now() - t0) * 1e3)
        return err(f"{type(e).__name__}: {e}")
    out = jsonify({"accepted": d.accepted, "reason": d.reason, "checks": {k: [ok, det] for k, (ok, det) in d.checks.items()},
                   "terms": d.accept_terms(), "new_root": d.new_root, "new_version": d.new_version, "resource": d.resource})
    bad = d.failed()
    rec("request", str(msg.get("n", ""))[:8], msg.get("id_d", ""), "ACCEPT" if d.accepted else "REJECT:" + (bad[0] if bad else ""),
        (c1 - c0) * 1e3, (now() - t0) * 1e3, steps(c0, (c1 - c0) * 1e3))
    return out

@app.get("/state")
def get_state():
    id_d = request.args.get("id_d", type=int)
    if id_d is not None:
        if id_d not in verifier.devices:
            return err("unknown device", 404)
        return jsonify(verifier.device_state(id_d))
    sysst = verifier.device_state(SYSTEM)
    return jsonify({"epoch": sysst["epoch"], "policy_version": sysst["policy_version"], "system_root": sysst["root"],
                    "system_version": sysst["version"],
                    "devices": {str(i): {k: verifier.device_state(i)[k] for k in ("root", "version")} for i in verifier.devices}})

@app.get("/log")
def log():
    id_d = request.args.get("id_d", type=int)
    return jsonify(verifier._pds.chain(id_d if id_d in verifier.devices else SYSTEM).log)

@app.get("/verify_chain")
def verify_chain():
    res = {"system": verifier.verify_chain(SYSTEM)}
    for i in verifier.devices:
        res[str(i)] = verifier.verify_chain(i)
    return jsonify({"ok": all(res.values()), "chains": res})

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=PORT, threaded=True, use_reloader=False)
