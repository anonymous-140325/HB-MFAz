"""Loader for the public SRAM start-up dataset used to choose the PUF cells and to evaluate them:
S. Vinagrero et al., "SRAM-Based PUF Readouts", Scientific Data 10, 333 (2023); data: Zenodo, doi 10.5281/zenodo.7529513.
84 STM32 Nucleo boards, 9 power-ups each, 80 KB of SRAM per power-up (crps.csv, 160 rows of 512 bytes per power-up).

The dataset is NOT part of this repository: download it and put crps.csv into dataset\\ (or set FH_DATASET_DIR).
"""
import csv
import os
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
REGION = 512
N_REGIONS = 160
BASE = 0x20000000

def dataset_dir() -> Path:
    env = os.environ.get("FH_DATASET_DIR")
    p = Path(env) if env else ROOT / "dataset"
    if (p / "crps.csv").exists() or (p / "sram_cache.npz").exists():
        return p
    raise FileNotFoundError("dataset not found: put crps.csv into dataset\\ or set FH_DATASET_DIR")

def load():
    """(mem [D, S, 81920] uint8, uids, dates). Uses sram_cache.npz when present, otherwise parses crps.csv once
    (the cache is written to this repository's data_cache folder, never into the dataset folder)."""
    d = dataset_dir()
    mine = ROOT / "data_cache" / "sram_cache.npz"
    for c in (d / "sram_cache.npz", mine):
        if c.exists():
            z = np.load(c, allow_pickle=True)
            return z["mem"], [str(u) for u in z["uids"]], z["dates"]
    csv.field_size_limit(1 << 28)
    per = {}
    t0 = time.time()
    with open(d / "crps.csv", newline="") as f:
        r = csv.reader(f)
        next(r)
        for row in r:
            key = (row[1], int(row[2]))
            reg = (int(row[3], 16) - BASE) // REGION
            per.setdefault(key, {}).setdefault(row[5], np.zeros(REGION * N_REGIONS, np.uint8))[reg * REGION:(reg + 1) * REGION] = \
                np.array(row[4].split(","), dtype=np.uint8)
    print(f"parsed crps.csv in {time.time() - t0:.0f} s")
    keys = sorted(per)
    S = min(len(per[k]) for k in keys)
    mem = np.zeros((len(keys), S, REGION * N_REGIONS), np.uint8)
    dates = np.empty((len(keys), S), dtype=object)
    for i, k in enumerate(keys):
        for j, dt in enumerate(sorted(per[k])[:S]):
            mem[i, j] = per[k][dt]
            dates[i, j] = dt
    uids = [f"{k[0]}-{k[1]}" for k in keys]
    mine.parent.mkdir(exist_ok=True)
    np.savez_compressed(mine, mem=mem, uids=np.array(uids), dates=dates)
    return mem, uids, dates

def usable_region(mem):
    """Longest run of 1 KB blocks that look like start-up data; the stack/code area at the ends is zero or fixed firmware data."""
    D, S, NB = mem.shape
    blk = 1024
    ok = []
    for b in range(0, NB, blk):
        first = np.unpackbits(mem[:, 0, b:b + blk], axis=-1)
        dev = np.abs(first.mean(axis=0) - 0.5).mean()
        zero = (mem[:, :, b:b + blk] == 0).mean()
        ok.append(dev < 0.32 and zero < 0.2)
    best, cur, start = (0, 0), 0, 0
    for i, v in enumerate(ok + [False]):
        if v:
            if cur == 0:
                start = i
            cur += 1
        else:
            if cur > best[1] - best[0]:
                best = (start, start + cur)
            cur = 0
    return best[0] * blk, best[1] * blk
