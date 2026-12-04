"""The timing table of enrollments done on the board: mean and standard deviation of every step over the last N accepted enrollments.

Reads (in logs\\, or --dir):
  enroll_board_timings.csv  one row per enrollment, written by relay.py (board steps from the board's cycle counter)
  server_timings.csv        the verifier's registration time, joined by the first bytes of the helper data
    python evaluation\\enroll_timing_table.py --board board3 [--last 20] [--md out.md] [--tex out.tex]
Only needs the standard library.
"""
import argparse
import csv
import os
import statistics as st

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BOARD = ["capture", "bch_init", "seed", "gen_code", "sha256_k0", "gen", "kmix", "hkdf_extract", "hkdf_expand", "key_schedule", "board_total",
         "round_trip", "nv_write", "press_to_enrolled"]
ROWS = [("device", "FE.Gen: randomness, codewords and XOR (no key hash)", "fe_gen", 2),
        ("device", "randomness from SRAM noise", "seed", 2), ("device", "FE generation: codewords and XOR", "gen_code", 2),
        ("device", "K_PUF = SHA-256", "sha256_k0", 2), ("device", "FE generation without the randomness", "gen", 2),
        ("device", "K_mix = H(PSK, K_PUF)", "kmix", 2), ("device", "HKDF (Extract + Expand)", "hkdf", 2),
        ("device", "whole enrollment computation", "board_total", 2), ("device", "store helper data in EEPROM", "nv_write", 2),
        ("device", "BCH set-up (once per power-up)", "bch_init", 2), ("device", "read the PUF cells", "capture", 3),
        ("verifier", "register the device", "register", 3), ("end-to-end", "registration message to answer", "round_trip", 2),
        ("end-to-end", "enrollment start to stored", "press_to_enrolled", 1)]
TEX = [("IoT Device", [("FE generation", "fe_gen", 1)])]

def read(path):
    if not os.path.exists(path):
        raise SystemExit(f"missing: {path}")
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=os.path.join(ROOT, "logs"))
    ap.add_argument("--board", default="")
    ap.add_argument("--last", type=int, default=20, help="use the last N accepted enrollments (0 = all)")
    ap.add_argument("--skip", action="append", default=[], metavar="TIME",
                    help="leave out the row with this time, e.g. a repeat without a new power-up (relay.log shows 'corrected 0 of ...'); repeatable")
    ap.add_argument("--md", default="")
    ap.add_argument("--tex", default="")
    a = ap.parse_args()
    server = {r["key"]: r for r in read(os.path.join(a.dir, "server_timings.csv")) if r["endpoint"] == "register" and r["key"]}
    rows, skipped = [], 0
    log = read(os.path.join(a.dir, "enroll_board_timings.csv"))
    unknown = set(a.skip) - {r["time"] for r in log}
    if unknown:
        raise SystemExit(f"--skip: no row with time {sorted(unknown)}")
    for r in log:
        if r["time"] in a.skip or r["outcome"] != "ACCEPT" or (a.board and r["board"] != a.board):
            continue
        try:
            d = {s: float(r[s + "_ms"]) for s in BOARD}
            d["register"] = float(server[r["key"]]["core_ms"])
        except (KeyError, ValueError):
            skipped += 1
            continue
        d["hkdf"] = d["hkdf_extract"] + d["hkdf_expand"]
        d["fe_gen"] = d["seed"] + d["gen_code"]
        rows.append(d)
    rows = rows[-a.last:] if a.last else rows
    if not rows:
        raise SystemExit(f"no accepted enrollment with all timing values found ({skipped} incomplete)")

    def ms(key):
        xs = [r[key] for r in rows]
        return st.mean(xs), st.pstdev(xs), min(xs), max(xs)

    md = [f"### Enrollments on the board (Phase I): {len(rows)}\n", "| entity | step | mean ms | sd | min | max |", "|---|---|---|---|---|---|"]
    for who, name, key, d in ROWS:
        md.append(f"| {who} | {name} | " + " | ".join(f"{v:.{d}f}" for v in ms(key)) + " |")
    tex = [f"% Phase I row for the timing table (mean and standard deviation over {len(rows)} enrollments)",
           f"% includes {ms('seed')[0]:.2f} ms to make the randomness; excludes the BCH set-up of {ms('bch_init')[0]:.2f} ms (once per power-up)"]
    for n, (who, steps) in enumerate(TEX):
        for i, (name, key, d) in enumerate(steps):
            m, s = ms(key)[:2]
            first = "" if i else (f"\\multirow{{{len(steps)}}}{{*}}{{{who}}}" if len(steps) > 1 else who)
            tex.append(f"{first + ' ' if first else ' '}& {name} & ${m:.{d}f} \\pm {s:.{d}f}$ \\\\")
        tex.append("\\midrule")
    md, tex = "\n".join(md), "\n".join(tex)
    print(md + "\n\n" + tex)
    if a.last and len(rows) < a.last:
        print(f"\nNOTE: only {len(rows)} of the {a.last} enrollments asked for are in the logs.")
    if skipped:
        print(f"\nNOTE: {skipped} accepted enrollment(s) left out because a value is missing.")
    for path, text in ((a.md, md), (a.tex, tex)):
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(text + "\n")
            print(f"written to {path}")

if __name__ == "__main__":
    main()
