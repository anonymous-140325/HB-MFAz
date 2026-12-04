"""Bit security of the PUF key:   H_secret = sum over the selected cells of -log2(p_max)  -  blocks x (n - k)

  cells     the 255 x blocks cells of the usable SRAM region whose P(1) over the 84 dataset boards is closest to 0.5
  p_max     max(p, 1 - p), p = share of boards whose value (majority of all their reads) is 1.  Counted over the dataset boards plus
            every board with reads in reads\\<board>\\ (with --dataset-only: the 84 dataset boards)
  leak      the code-offset helper data leaks at most n - k = 255 - 47 = 208 bits per block
The estimate assumes independent cells. Writes every cell to logs\\secret_bits_cells.csv.

    python evaluation\\secret_bits.py [--blocks 5] [--dataset-only] [--show 12]
"""
import argparse
import csv
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from fhm import dataset_puf as dp

ap = argparse.ArgumentParser()
ap.add_argument("--blocks", type=int, default=5, help="number of 255-bit blocks (cells = 255 x blocks)")
ap.add_argument("--dataset-only", action="store_true", help="estimate p over the 84 dataset boards only (ignore reads\\)")
ap.add_argument("--show", type=int, default=12, help="how many cells to list one by one")
ap.add_argument("--k", type=int, default=47, help="BCH(255,k); the helper leaks 255 - k bits per block")
a = ap.parse_args()
NB, NBLK = 255, a.blocks
LEAK = NB - a.k

mem, _, _ = dp.load()
D84 = mem.shape[0]
lo, hi = dp.usable_region(mem)
boards = [mem[i] for i in range(D84)]
if not a.dataset_only:
    for p in sorted((ROOT / "reads").glob("*")):
        files = sorted(p.glob("read_*.bin"))
        if files:
            boards.append(np.stack([np.fromfile(f, np.uint8) for f in files]))
D = len(boards)
acc = np.zeros((hi - lo) * 8, np.int32)
for i in range(D84):
    acc += (np.unpackbits(boards[i][:, lo:hi], axis=-1).sum(axis=0) * 2 > len(boards[i]))
cells = np.sort(np.argsort(np.abs(acc / D84 - 0.5), kind="stable")[:NB * NBLK]) + lo * 8

def _vote(i):
    r = boards[i]
    return np.unpackbits(r, axis=-1)[:, cells].sum(axis=0) * 2 > len(r)

W = np.stack([_vote(i) for i in range(D)])
ones = W.sum(axis=0)
p = ones / D
chance = np.maximum(p, 1 - p)
bits = -np.log2(chance)

print(f"layout: {NBLK} blocks = {len(cells)} cells;  {D} boards for the estimate ({D84} dataset + {D - D84} own), "
      f"cells chosen on the {D84} dataset boards;  BCH(255,{a.k}) leaks {LEAK} bits per block\n")
print(f"STEP 1-4, per cell (the first {a.show} cells):")
print(f"  {'cell':>7s} {'boards with 1':>14s} {'p':>7s} {'more likely':>12s} {'chance':>7s} {'bits':>6s}")
for j in range(a.show):
    print(f"  {cells[j]:7d} {ones[j]:>9d} / {D} {p[j]:7.3f} {('1' if p[j] >= 0.5 else '0'):>12s} {chance[j]:7.3f} {bits[j]:6.3f}")
print("  ... and the same for all cells (saved to the CSV)\n")

print("How the cells are spread (number of cells per chance level):")
edges = [(0.50, 0.55), (0.55, 0.60), (0.60, 0.65), (0.65, 0.70), (0.70, 1.01)]
print(f"  {'chance of the likelier value':>30s} {'cells':>6s} {'bits per cell':>14s} {'bits in total':>14s}")
for lo_e, hi_e in edges:
    m = (chance >= lo_e) & (chance < hi_e)
    if m.any():
        print(f"  {lo_e:>13.2f} .. {min(hi_e, 1.0):<5.2f}{'':>10s} {int(m.sum()):6d} {bits[m].mean():14.3f} {bits[m].sum():14.1f}")
print(f"  {'all':>30s} {len(cells):6d} {bits.mean():14.3f} {bits.sum():14.1f}\n")

print("STEP 5-7, per block of 255 cells:")
print(f"  {'block':>5s} {'cells':>11s} {'entropy (sum of bits)':>22s} {'helper leaks':>13s} {'secret left':>12s}")
tot = 0.0
for b in range(NBLK):
    e = bits[b * NB:(b + 1) * NB].sum()
    tot += e - LEAK
    print(f"  {b + 1:5d} {b * NB:>5d}..{(b + 1) * NB - 1:<5d} {e:22.1f} {'- ' + str(LEAK):>13s} {e - LEAK:12.1f}")
print(f"  {'total':>5s} {'':>11s} {bits.sum():22.1f} {'- ' + str(LEAK * NBLK):>13s} {tot:12.1f}   <- secret bits left (estimate)")
print(f"\n  = {len(cells)} cells x {bits.mean():.3f} bit per cell = {bits.sum():.0f} bits of response entropy;  minus {NBLK} blocks x {LEAK} = {LEAK * NBLK};  left: {tot:.0f} bits (target 128)")

out = ROOT / "logs" / "secret_bits_cells.csv"
out.parent.mkdir(exist_ok=True)
with open(out, "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["cell_index", "block", "boards_with_1", "boards", "p", "chance_of_likelier", "bits"])
    for j in range(len(cells)):
        w.writerow([int(cells[j]), j // NB + 1, int(ones[j]), D, f"{p[j]:.4f}", f"{chance[j]:.4f}", f"{bits[j]:.4f}"])
print(f"\nall {len(cells)} cells: {out}")
