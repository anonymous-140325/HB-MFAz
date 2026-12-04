"""The timing table of session establishment and access requests: mean and standard deviation of every step over the last N accepted
requests, and over the session establishments of the same run.

Reads (in logs\\, or --dir):
  access_timings.csv   one row per request, written by relay.py: the device steps (board's cycle counter) and press-to-verdict
  session_timings.csv  one row per session establishment, written by relay.py
  server_timings.csv   one row per verifier call, written by server.py; joined to the request / session by the nonce

    python evaluation\\timing_table.py --board board3 [--last 100] [--md out.md] [--tex out.tex]

Prints every step (Markdown) and a LaTeX table with the main steps. Only requests that were accepted and have all values are used.
Standard deviations are population standard deviations; a combined row (HKDF, sign + CAS) is summed per request first.
Only needs the standard library.
"""
import argparse
import csv
import os
import statistics as st
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEVICE = ["bch_decode", "sha256_k0", "kmix", "hkdf_extract", "hkdf_expand", "key_schedule", "encode_q", "hmac", "board_total", "press_to_verdict"]

def read(path):
    if not os.path.exists(path):
        raise SystemExit(f"missing: {path}")
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))

SESSION = ["bch_decode", "sha256_k0", "kmix", "hkdf_extract", "hkdf_expand", "key_schedule", "encode_a", "hmac", "board_total"]

def server_rows(log_dir):
    server = {}
    for r in read(os.path.join(log_dir, "server_timings.csv")):
        k = (r["endpoint"], r["key"])
        if server.get(k, {}).get("outcome") != "ACCEPT":
            server[k] = r
    return server

def collect(log_dir, board, last):
    """[{step: ms}] of the accepted requests (oldest first), and how many accepted requests had to be left out."""
    server = server_rows(log_dir)
    rows, skipped = [], 0
    for r in read(os.path.join(log_dir, "access_timings.csv")):
        if r["outcome"] != "ACCEPT" or (board and r["board"] != board):
            continue
        t, q = server.get(("tuple", r["key"])), server.get(("request", r["key"]))
        try:
            d = {s: float(r[s + "_ms"]) for s in DEVICE}
            d.update(tuple=float(t["core_ms"]), checks=float(q["checks_ms"]), sign=float(q["sign_ms"]), cas=float(q["cas_ms"]),
                     authorize=float(q["core_ms"]))
        except (TypeError, KeyError, ValueError):
            skipped += 1
            continue
        d["hkdf"] = d["hkdf_extract"] + d["hkdf_expand"]
        d["sign_cas"] = d["sign"] + d["cas"]
        d["time"] = r["time"]
        rows.append(d)
    return (rows[-last:] if last else rows), skipped

def collect_sessions(log_dir, board, since):
    """[{step: ms}] of the accepted session establishments from time `since` on (the run of the selected requests)."""
    server = server_rows(log_dir)
    rows, skipped = [], 0
    for r in read(os.path.join(log_dir, "session_timings.csv")):
        if r["outcome"] != "ACCEPT" or (board and r["board"] != board) or r["time"] < since:
            continue
        c, q = server.get(("auth", r["key"])), server.get(("session", r["key"]))
        try:
            d = {"s_" + s: float(r[s + "_ms"]) for s in SESSION}
            d.update(s_press=float(r["press_to_session_ms"]), s_challenge=float(c["core_ms"]), s_verify=float(q["core_ms"]))
        except (TypeError, KeyError, ValueError):
            skipped += 1
            continue
        d["s_hkdf"] = d["s_hkdf_extract"] + d["s_hkdf_expand"]
        rows.append(d)
    return rows, skipped

SES_ALL = [("device", "FE reproduction (BCH decode)", "s_bch_decode", 2), ("device", "K_PUF = SHA-256", "s_sha256_k0", 2),
           ("device", "K_mix = H(PSK, K_PUF)", "s_kmix", 2), ("device", "HKDF (Extract + Expand)", "s_hkdf", 2),
           ("device", "Encode A", "s_encode_a", 2), ("device", "HMAC proof", "s_hmac", 2),
           ("device", "whole session proof on the board", "s_board_total", 2), ("verifier", "authentication challenge", "s_challenge", 3),
           ("verifier", "verify proof and create session", "s_verify", 3), ("end-to-end", "start to session reference", "s_press", 1)]

SES_TEX = [("Session: device", [("Session proof ($\\pi_A$, incl. key derivation)", "s_board_total", 1)]),
           ("Session: verifier", [("Challenge issue", "s_challenge", 3), ("Verify and create session", "s_verify", 3)]),
           ("Session: end-to-end", [("Start to session reference", "s_press", 1)])]

ALL = [("device", "FE reproduction (BCH decode)", "bch_decode", 2), ("device", "K_PUF = SHA-256", "sha256_k0", 2),
       ("device", "K_mix = H(PSK, K_PUF)", "kmix", 2), ("device", "HKDF-Extract", "hkdf_extract", 2),
       ("device", "HKDF-Expand", "hkdf_expand", 2), ("device", "HKDF (Extract + Expand)", "hkdf", 2),
       ("device", "key schedule (K_mix + HKDF)", "key_schedule", 2), ("device", "Encode Q", "encode_q", 2),
       ("device", "HMAC proof", "hmac", 2), ("device", "whole request on the board", "board_total", 2),
       ("verifier", "tuple issue", "tuple", 3), ("verifier", "checks", "checks", 3), ("verifier", "sign access event", "sign", 3),
       ("verifier", "commit with CAS", "cas", 3), ("verifier", "sign + commit with CAS", "sign_cas", 3),
       ("verifier", "authorize in total", "authorize", 3), ("end-to-end", "request start to verdict", "press_to_verdict", 1)]

TEX = [("IoT Device", [("FE reproduction", "bch_decode", 1), ("PUF key hash ($K_{\\mathrm{PUF}}$)", "sha256_k0", 2),
                       ("Factor mixing ($K_{\\mathrm{mix}}$)", "kmix", 2), ("HKDF (extract and expand)", "hkdf", 2),
                       ("Encode $Q$", "encode_q", 2), ("HMAC proof ($\\pi_D$)", "hmac", 2)]),
       ("Gateway (Verifier)", [("Tuple issue", "tuple", 3), ("Verifier checks", "checks", 3), ("Sign and commit with CAS", "sign_cas", 3)]),
       ("End-to-end", [("Request start to verdict", "press_to_verdict", 1)])]

def ms(rows, key):
    xs = [r[key] for r in rows]
    return st.mean(xs), st.pstdev(xs)

def md_table(title, rows, steps):
    out = [f"### {title}: {len(rows)}\n", "| entity | step | mean ms | sd | min | max |", "|---|---|---|---|---|---|"]
    for who, name, key, d in steps:
        m, s = ms(rows, key)
        xs = [r[key] for r in rows]
        out.append(f"| {who} | {name} | {m:.{d}f} | {s:.{d}f} | {min(xs):.{d}f} | {max(xs):.{d}f} |")
    return out

def markdown(rows, sessions):
    out = md_table("Session establishments (Phase II)", sessions, SES_ALL) + [""] if sessions else []
    out += md_table("Accepted access requests (Phases III and IV)", rows, ALL)
    total = ms(rows, "board_total")[0]
    out.append(f"\nFE reproduction is {100 * ms(rows, 'bch_decode')[0] / total:.1f} % of the request on the board.")
    return "\n".join(out)

def latex(rows, sessions):
    out = ["\\begin{table}[htb]", "\\centering",
           "\\caption{Execution time of the main steps of session establishment and of an access request (mean $\\pm$ standard deviation over "
           f"{len(sessions)} session establishments and {len(rows)} accepted requests). The end-to-end times run from the start on the device "
           "to the receipt of the verifier's answer, and include the latency of the serial link, the relay, and the local HTTP connection.}",
           "\\label{tab:timing}", "\\begin{tabular}{llc}", "\\toprule", "Entity & Function & Time (ms) \\\\", "\\midrule"]
    groups = ([(who, steps, sessions) for who, steps in SES_TEX] if sessions else []) + [(who, steps, rows) for who, steps in TEX]
    for n, (who, steps, data) in enumerate(groups):
        for i, (name, key, d) in enumerate(steps):
            m, s = ms(data, key)
            first = "" if i else (f"\\multirow{{{len(steps)}}}{{*}}{{{who}}}" if len(steps) > 1 else who)
            out.append(f"{first + ' ' if first else ' '}& {name} & ${m:.{d}f} \\pm {s:.{d}f}$ \\\\")
        out.append("\\midrule" if n < len(groups) - 1 else "\\bottomrule")
    out += ["\\end{tabular}", "\\end{table}"]
    return "\n".join(out)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=os.path.join(ROOT, "logs"))
    ap.add_argument("--board", default="")
    ap.add_argument("--last", type=int, default=100, help="use the last N accepted requests (0 = all)")
    ap.add_argument("--md", default="")
    ap.add_argument("--tex", default="")
    a = ap.parse_args()
    rows, skipped = collect(a.dir, a.board, a.last)
    if not rows:
        raise SystemExit(f"no accepted request with all timing values found ({skipped} incomplete)")
    start = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.mktime(time.strptime(rows[0]["time"], "%Y-%m-%d %H:%M:%S")) - 30))
    sessions, s_skipped = collect_sessions(a.dir, a.board, start if a.last else "")
    skipped += s_skipped
    md, tex = markdown(rows, sessions), latex(rows, sessions)
    print(md + "\n\n" + tex)
    if a.last and len(rows) < a.last:
        print(f"\nNOTE: only {len(rows)} of the {a.last} requests asked for are in the logs.")
    if skipped:
        print(f"\nNOTE: {skipped} accepted request(s) or session(s) left out because a value is missing.")
    for path, text in ((a.md, md), (a.tex, tex)):
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(text + "\n")
            print(f"written to {path}")

if __name__ == "__main__":
    main()
