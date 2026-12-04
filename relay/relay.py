"""Laptop relay between the STM32 board (USB serial) and the FH-MFAz verifier server (server\\server.py, HTTP).

The board has no network. It prints a request line over the USB serial line; this script does the HTTP part:
    board  @ENROLL <id_d> <K_auth> <P> ->  POST /register          ->  board  @ENR OK <e0> | @ENR REJECT <reason>   (Phase I)
    board  @AUTH <id_d>               ->  GET  /auth/<id_d>       ->  board  @CHL <n> <ID_v> <P_FE>               (Phase II)
    board  @APROOF <pi_A>             ->  POST /session             ->  board  @SES OK <sid> <ttl> | @SES REJECT <reason>
    board  @REQ <id_d> <op> <res> <sid> ->  GET /tuple/<id_d>     ->  board  @TUP <e> <n> <R_j> <ID_v> <P_FE>     (Phase III)
    board  @PROOF <pi_D>              ->  POST /request (Q + proof) ->  board  @RES ACCEPT|REJECT <reason>        (Phase IV)
The relay builds no key and no proof; the board does. It only carries messages. At enrollment it passes K_auth on to the verifier
(the provisioning channel is assumed secure) and writes it to no log; logs\\enrollments.jsonl keeps the public helper data and a
4-byte fingerprint, logs\\enroll_board_timings.csv the times of every enrollment.
It also logs everything the board prints (logs\\relay.log) and the measured times (logs\\timings.csv).
One row per access request with every segment of the chain is in logs\\access_timings.csv, one row per session establishment in logs\\session_timings.csv.

Link (give one; with none this script only prints this help, nothing is opened):
    --port COM6                 the board's ST-LINK virtual COM port (needs pyserial); 115200 baud
    --exe build\\board1\\host.exe --sram reads\\board1\\read_007.bin
                                no hardware: run the laptop build of the board code instead (same code, recorded SRAM read)
Server: --server http://127.0.0.1:8310   (start server\\server.py first, enroll the board with --keys I,E, then grant it access)
    --press N   (exe mode) simulate N presses of B1.   Stop with Ctrl+C (the port is closed properly).
    --keys I,S,A,A --quit   send these keys over the serial line (I = power-up report, E = enroll, S = establish a session, A = request), then exit.

access_timings.csv also holds every device step of the request in ms (board's cycle counter): BCH decode, SHA-256 -> K_PUF, K_mix,
HKDF-Extract, HKDF-Expand, the whole key schedule, encoding of Q, HMAC proof, whole request, and press to verdict.
session_timings.csv is the same for every session establishment (start to session reference).
"""
import argparse
import atexit
import csv
import functools
import hashlib
import json
import os
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fe_common import LOGS, BoardLog, http, open_link, parse_kv

print = functools.partial(print, flush=True)

BOARD_STAGES = ("board_total", "bch_decode", "sha256_k0", "kmix", "hkdf_extract", "hkdf_expand", "key_schedule", "encode_q", "hmac")
AUTH_STAGES = ("board_total", "bch_decode", "sha256_k0", "kmix", "hkdf_extract", "hkdf_expand", "key_schedule", "encode_a", "hmac")
ENR_STAGES = ("capture", "bch_init", "seed", "gen_code", "sha256_k0", "gen", "kmix", "hkdf_extract", "hkdf_expand", "key_schedule", "board_total",
              "round_trip", "nv_write", "press_to_enrolled")
ENR_COLS = ["time", "board", "id_d", "outcome", "key", "post_register_ms", "relay_total_ms"] + [s + "_ms" for s in ENR_STAGES]
SES_COLS = ["time", "board", "id_d", "outcome", "key", "get_challenge_ms", "challenge_to_proof_ms", "post_session_ms", "relay_total_ms",
            "press_to_session_ms"] + [s + "_ms" for s in AUTH_STAGES]

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", default="")
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument("--exe", default="")
    ap.add_argument("--sram", default="")
    ap.add_argument("--server", default="http://127.0.0.1:8310")
    ap.add_argument("--press", type=int, default=0)
    ap.add_argument("--keys", default="", help="simulate the buttons over the serial line (real board too), e.g. --keys 3,A : 1-4 choose read res1 / read res2 / write res1 / write res2, "
                                               "N = short press (next entry), E = enroll, S = establish a session, A = send the selected request, I = print the power-up report")
    ap.add_argument("--repeat", type=int, default=1, help="with --keys: run the key sequence this many times")
    ap.add_argument("--quit", action="store_true", help="with --keys: exit when the key sequence has finished")
    ap.add_argument("--poll", type=float, default=0, help="health poll: every N minutes (and once at start) send the board an I and log whether it answered")
    a = ap.parse_args()
    link = open_link(a.port, a.exe, a.sram, a.baud)
    if link is None:
        print("no link given (no --port, no --exe): nothing to do. See --help.")
        return 2
    log = BoardLog("relay", sim=bool(a.exe))
    atexit.register(link.close)
    atexit.register(log.close)

    ACC_COLS = ["time", "board", "id_d", "op", "res", "outcome", "key", "get_tuple_ms", "tuple_to_proof_ms", "post_request_ms", "relay_total_ms",
                "press_to_verdict_ms"] + [s + "_ms" for s in BOARD_STAGES]
    acc_dir = LOGS + ("_sim" if a.exe else "")
    os.makedirs(acc_dir, exist_ok=True)
    acc_path = os.path.join(acc_dir, "access_timings.csv")
    acc_new = not os.path.exists(acc_path)
    acc_f = open(acc_path, "a", newline="", encoding="utf-8")
    acc_w = csv.writer(acc_f)
    if acc_new:
        acc_w.writerow(ACC_COLS)
    cur = [None]

    def acc_flush():
        c = cur[0]
        if c is not None:
            acc_w.writerow([BoardLog.now(), c.get("board", ""), c.get("id_d", ""), c.get("op", ""), c.get("res", ""), c.get("outcome", ""), c.get("key", "")]
                           + [f"{c[k]:.3f}" if k in c else "" for k in ACC_COLS[7:]])
            acc_f.flush()
        cur[0] = None
    atexit.register(acc_flush)
    atexit.register(acc_f.close)

    ses_path = os.path.join(acc_dir, "session_timings.csv")
    ses_new = not os.path.exists(ses_path)
    ses_f = open(ses_path, "a", newline="", encoding="utf-8")
    ses_w = csv.writer(ses_f)
    if ses_new:
        ses_w.writerow(SES_COLS)
    ses = [None]

    def ses_flush():
        c = ses[0]
        if c is not None:
            ses_w.writerow([BoardLog.now(), c.get("board", ""), c.get("id_d", ""), c.get("outcome", ""), c.get("key", "")]
                           + [f"{c[k]:.3f}" if k in c else "" for k in SES_COLS[5:]])
            ses_f.flush()
        ses[0] = None
    atexit.register(ses_flush)
    atexit.register(ses_f.close)
    enr_path = os.path.join(acc_dir, "enroll_board_timings.csv")
    enr_new = not os.path.exists(enr_path)
    enr_f = open(enr_path, "a", newline="", encoding="utf-8")
    enr_w = csv.writer(enr_f)
    if enr_new:
        enr_w.writerow(ENR_COLS)
    enr = [None]

    def enr_flush():
        c = enr[0]
        if c is not None:
            enr_w.writerow([BoardLog.now(), c.get("board", ""), c.get("id_d", ""), c.get("outcome", ""), c.get("key", "")]
                           + [f"{c[k]:.3f}" if k in c else "" for k in ENR_COLS[5:]])
            enr_f.flush()
        enr[0] = None
    atexit.register(enr_flush)
    atexit.register(enr_f.close)
    print(f"relay: link {'exe ' + a.exe if a.exe else a.port}, server {a.server}   (stop with Ctrl+C)   logs: logs\\relay.log, logs\\timings.csv")

    if a.exe and a.press:
        def presses():
            for _ in range(a.press):
                time.sleep(0.5)
                link.write(b"A")
                time.sleep(1.5)
            link.write(b"Q")
        threading.Thread(target=presses, daemon=True).start()

    if a.keys:
        keys = [k for k in a.keys.replace(",", " ").upper().split() if k]
        bad = [k for k in keys if k not in ("1", "2", "3", "4", "N", "E", "S", "A", "I")]
        if bad:
            print(f"--keys: not understood: {bad}  (use 1 2 3 4 N E S A I)")
            return 2

        def keypresses():
            time.sleep(4)
            for rnd in range(a.repeat):
                for k in keys:
                    link.write(k.encode())
                    print(f"  relay [{time.strftime('%H:%M:%S')}]: simulated button -> sent '{k}'" + (f"   (round {rnd + 1}/{a.repeat})" if a.repeat > 1 else ""))
                    time.sleep(5 if k in ("A", "S", "E") else 2)
            if a.quit:
                print(f"  relay: key sequence finished ({a.keys!r} x {a.repeat}); closing")
                if a.exe:
                    link.write(b"Q")
                else:
                    link.stop = True
                return
            print(f"  relay: key sequence finished ({a.keys!r} x {a.repeat}); the relay keeps running, stop with Ctrl+C")
        threading.Thread(target=keypresses, daemon=True).start()

    last_rx = [time.time()]
    if a.poll > 0:
        t_open = time.time()
        who = a.port or a.exe

        def poller():
            first = True
            while True:
                time.sleep(3 if first else a.poll * 60)
                first = False
                sent = time.time()
                try:
                    link.write(b"I")
                except Exception as e:
                    log.raw(f"POLL {who}: write failed {e}")
                    print(f"  relay [{time.strftime('%H:%M:%S')}]: POLL write failed: {e}")
                    continue
                time.sleep(8)
                ok = last_rx[0] >= sent
                msg = f"POLL {who}: board {'ANSWERED' if ok else 'NO REPLY'} ({(sent - t_open) / 60:.0f} min after the relay opened the port)"
                log.raw(msg)
                print(f"  relay [{time.strftime('%H:%M:%S')}]: {msg}")
        threading.Thread(target=poller, daemon=True).start()
        print(f"relay: health poll every {a.poll:g} min (first one in a few seconds); results in logs\\relay.log as 'POLL ...'")

    tup = chl = None
    accepted = rejected = sessions = 0
    while True:
        line = link.readline()
        t_rx = time.perf_counter()
        if line is None:
            break
        if not line:
            continue
        last_rx[0] = time.time()
        if line.startswith("@ENROLL "):
            parts = line.split()
            if len(parts) != 4:
                print("  relay: malformed @ENROLL line (not shown)")
                continue
            id_d, k_auth, helper = parts[1], parts[2], parts[3]
            log.raw(f"@ENROLL {id_d} (K_auth and helper data not logged)")
            enr_flush()
            enr[0] = c = {"board": log.names.get(int(id_d), log.board), "id_d": id_d, "key": helper[:8]}
            body = {"id_d": int(id_d), "k_auth": k_auth, "helper": {"n": 255, "k": 47, "blocks": len(helper) // 64, "helper": helper}}
            p0 = time.perf_counter()
            code, d = http("POST", f"{a.server}/register", body)
            c["post_register_ms"] = (time.perf_counter() - p0) * 1000
            if code == 200 and d.get("ok"):
                link.write(f"@ENR OK {d['e0']}\n".encode())
                c["outcome"] = "ACCEPT"
                fp = hashlib.sha256(bytes.fromhex(k_auth)).hexdigest()[:8]
                with open(os.path.join(acc_dir, "enrollments.jsonl"), "a", encoding="utf-8") as f:
                    f.write(json.dumps({"time": BoardLog.now(), "board": c["board"], "id_d": int(id_d), "fp": fp, "helper": body["helper"]}) + "\n")
                print(f"  relay: board {id_d} REGISTERED at the verifier (helper data {len(helper) // 2} bytes, K_auth fingerprint {fp})")
            else:
                link.write(f"@ENR REJECT server-error-{code}\n".encode())
                c["outcome"] = f"server-error-{code}"
                print(f"  relay: server answered HTTP {code} for /register")
            c["relay_total_ms"] = (time.perf_counter() - t_rx) * 1000
            log.raw(f"relay enrollment: {c['outcome']}")
            continue
        if log.feed(line):
            if line.startswith("@TIMING") and ses[0] is not None:
                kind, kv = parse_kv(line)
                hz = kv.get("hz", 16_000_000)
                if kind == "auth":
                    for stage in AUTH_STAGES:
                        if stage in kv:
                            ses[0][stage + "_ms"] = kv[stage] * 1000 / hz
                elif kind == "session" and "press_to_session" in kv:
                    ses[0]["press_to_session_ms"] = kv["press_to_session"] * 1000 / hz
                    ses_flush()
            if line.startswith("@TIMING") and enr[0] is not None:
                kind, kv = parse_kv(line)
                hz = kv.get("hz", 16_000_000)
                if kind in ("enroll", "registered"):
                    for stage in ENR_STAGES:
                        if stage in kv:
                            enr[0][stage + "_ms"] = kv[stage] * 1000 / hz
                    if kind == "registered":
                        enr_flush()
            if line.startswith("@TIMING") and cur[0] is not None:
                kind, kv = parse_kv(line)
                hz = kv.get("hz", 16_000_000)
                if kind == "req":
                    for stage in BOARD_STAGES:
                        if stage in kv:
                            cur[0][stage + "_ms"] = kv[stage] * 1000 / hz
                elif kind == "verdict" and "press_to_verdict" in kv:
                    cur[0]["press_to_verdict_ms"] = kv["press_to_verdict"] * 1000 / hz
                    acc_flush()
            if line.startswith("@BOOT"):
                print(f"  board [{time.strftime('%H:%M:%S')}]: BOOT  {line[1:].strip()}")
            continue
        if line.startswith("#"):
            print(f"  board [{time.strftime('%H:%M:%S')}]:", line[1:].strip())
        elif line.startswith("@AUTH "):
            id_d = line.split()[1]
            ses_flush()
            ses[0] = {"board": log.names.get(int(id_d), log.board), "id_d": id_d, "t_req": t_rx}
            g0 = time.perf_counter()
            code, t = http("GET", f"{a.server}/auth/{id_d}")
            ses[0]["get_challenge_ms"] = (time.perf_counter() - g0) * 1000
            if code != 200:
                print(f"  relay: server answered HTTP {code} for /auth/{id_d}: {t}  (board times out)")
                ses[0]["outcome"] = f"auth-error-{code}"
                ses_flush()
                continue
            if "helper" not in t:
                print(f"  relay: the verifier has no helper data for id_d {id_d}: register the board first  (board times out)")
                ses[0]["outcome"] = "no-helper-data"
                ses_flush()
                continue
            chl = {"id_d": int(id_d), "n": t["n"], "id_v": t["id_v"]}
            print(f"  relay: challenge for id_d {id_d}: n={t['n'][:12]}... ID_v={t['id_v']} + helper data P_FE ({len(t['helper']) // 2} bytes)")
            link.write(f"@CHL {t['n']} {t['id_v']} {t['helper']}\n".encode())
            ses[0]["key"] = t["n"][:8]
            ses[0]["t_chl_tx"] = time.perf_counter()
        elif line.startswith("@APROOF ") and chl:
            c = ses[0] if ses[0] is not None else {}
            if "t_chl_tx" in c:
                c["challenge_to_proof_ms"] = (t_rx - c["t_chl_tx"]) * 1000
            p0 = time.perf_counter()
            code, d = http("POST", f"{a.server}/session", {**chl, "proof": line.split()[1]})
            c["post_session_ms"] = (time.perf_counter() - p0) * 1000
            chl = None
            if code != 200 or "accepted" not in d:
                print(f"  relay: server answered HTTP {code}: {d}")
                link.write(f"@SES REJECT server-error-{code}\n".encode())
                c["outcome"] = f"server-error-{code}"
            else:
                for name, (ok, detail) in d["checks"].items():
                    print(f"    {'PASS' if ok else 'FAIL'}  {name:<17} {detail}")
                if d["accepted"]:
                    print(f"  relay: session ESTABLISHED  sid={d['sid'][:12]}... lifetime {d['ttl_s']} s")
                    link.write(f"@SES OK {d['sid']} {d['ttl_s']}\n".encode())
                    sessions += 1
                else:
                    print("  relay: session REFUSED - " + d["reason"])
                    link.write(f"@SES REJECT {d['reason'].replace(' ', '_')[:80]}\n".encode())
                c["outcome"] = "ACCEPT" if d["accepted"] else "REJECT:" + d["reason"].split(":")[0]
            log.raw(f"relay session: {c.get('outcome', '')}")
            c["relay_total_ms"] = (time.perf_counter() - c.get("t_req", t_rx)) * 1000
        elif line.startswith("@REQ "):
            _, id_d, op, res, sid = line.split()
            acc_flush()
            cur[0] = {"board": log.board, "id_d": id_d, "op": op, "res": res, "t_req": t_rx}
            g0 = time.perf_counter()
            code, t = http("GET", f"{a.server}/tuple/{id_d}")
            cur[0]["get_tuple_ms"] = (time.perf_counter() - g0) * 1000
            if code != 200:
                print(f"  relay: server answered HTTP {code} for /tuple/{id_d}: {t}  (board times out)")
                cur[0]["outcome"] = f"tuple-error-{code}"
                acc_flush()
                continue
            if "helper" not in t:
                print(f"  relay: the verifier has no helper data for id_d {id_d}: register the board first  (board times out)")
                cur[0]["outcome"] = "no-helper-data"
                acc_flush()
                continue
            tup = {"id_d": int(id_d), "sid": sid, "op": op, "res": res, **t}
            print(f"  relay: tuple for id_d {id_d}: e={t['e']} n={t['n'][:12]}... R_j={t['r_j'][:12]}... ID_v={t['id_v']} + helper data P_FE")
            link.write(f"@TUP {t['e']} {t['n']} {t['r_j']} {t['id_v']} {t['helper']}\n".encode())
            cur[0]["key"] = t["n"][:8]
            cur[0]["t_tup_tx"] = time.perf_counter()
        elif line.startswith("@PROOF ") and tup:
            q = {"id_d": tup["id_d"], "sid": tup["sid"], "op": tup["op"], "res": tup["res"], "ctx": {}, "e": tup["e"], "n": tup["n"], "r_j": tup["r_j"],
                 "id_v": tup["id_v"]}
            c = cur[0] if cur[0] is not None else {}
            if "t_tup_tx" in c:
                c["tuple_to_proof_ms"] = (t_rx - c["t_tup_tx"]) * 1000
            p0 = time.perf_counter()
            code, d = http("POST", f"{a.server}/request", {**q, "proof": line.split()[1]})
            c["post_request_ms"] = (time.perf_counter() - p0) * 1000
            if code != 200 or "accepted" not in d:
                print(f"  relay: server answered HTTP {code}: {d}")
                link.write(f"@RES REJECT server-error-{code}\n".encode())
                c["outcome"] = f"server-error-{code}"
                c["relay_total_ms"] = (time.perf_counter() - c.get("t_req", t_rx)) * 1000
                rejected += 1
                continue
            for name, (ok, detail) in d["checks"].items():
                print(f"    {'PASS' if ok else 'FAIL'}  {name:<17} {detail}")
            print("  relay: verifier decision:", "ACCEPT" if d["accepted"] else "REJECT - " + d["reason"])
            if d["accepted"]:
                print(f"         history committed: root {d['new_root'][:16]}... version {d['new_version']}")
                print(f"         protected resource: {d.get('resource', '')}")
            accepted += d["accepted"]
            rejected += not d["accepted"]
            log.raw(f"relay decision: {'ACCEPT' if d['accepted'] else 'REJECT'} {d['reason']}")
            link.write(f"@RES {'ACCEPT' if d['accepted'] else 'REJECT'} {d['reason'].replace(' ', '_')[:80]}\n".encode())
            c["relay_total_ms"] = (time.perf_counter() - c.get("t_req", t_rx)) * 1000
            c["outcome"] = "ACCEPT" if d["accepted"] else "REJECT:" + d["reason"].split(":")[0]
            tup = None
        elif line.startswith("@ERR"):
            print("  board reported:", line)
        else:
            print("  board:", line)
    print(f"relay: link closed. sessions {sessions}, requests accepted {accepted}, rejected {rejected}")
    return 0

if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nrelay: stopped with Ctrl+C, port closed")
        sys.exit(0)
