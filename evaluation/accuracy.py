"""Accuracy of key regeneration: leave-one-out over ALL reads with the real fuzzy extractor (fhm.fuzzy).
Every read is used once as the enrollment W:   (P, K0) <- Gen(W)   (BCH(255,47), t=42; a single read, no majority vote)
and the other reads are fed to  K0' <- Rep(read, P);  the attempt is ACCEPTED when K0' == K0 (the same key is reproduced).
   same board  -> genuine : not reproduced = FALSE NEGATIVE (FN)
   other board -> impostor: reproduced     = FALSE POSITIVE (FP)
Cells: the 255 x blocks cells of the usable SRAM region closest to P(1)=0.5 over the 84 dataset boards.
Boards: the 84 dataset boards (9 reads each) plus every board with reads in reads\\<board>\\ (the published boards and any you add; they take no part in
the cell choice). With the 3 published boards (10 reads each) this is 786 reads = 6 318 genuine + 610 692 impostor attempts.
--full runs every attempt (about 5-6 min on 8 workers). Without it: ALL genuine attempts + for every enrolled read its --near closest
impostor reads (fewest errors in the worst block, the only ones that could possibly be accepted) + --rand random impostor reads.
Why the closest ones are enough as evidence for the rest: K0 is reproduced only if the decoder returns the enrolled codeword in every
block, which needs at most 42 errors in every block. The script also compares every real decode with that rule (mismatches are reported).

    python evaluation\\accuracy.py --full [--blocks 5] [--workers 8]
"""
import os

os.environ.setdefault("NUMBA_NUM_THREADS", "1")

import argparse
import multiprocessing as mp
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

_X = None

def _init(X):
    global _X
    from fhm import fuzzy
    _X = X
    fuzzy.warm_up(47)

def _run(task):
    from fhm import fuzzy
    i, helper, K0, js = task
    out = []
    for j in js:
        R, info = fuzzy.FuzzyExtractor.rep(_X[j], helper)
        out.append((i, j, R == K0, info["corrected_bits"], info["failed_blocks"]))
    return out

def main():
    from fhm import dataset_puf as dp
    from fhm import fuzzy
    ap = argparse.ArgumentParser()
    ap.add_argument("--near", type=int, default=20, help="per enrolled read: this many closest impostor reads (default 20)")
    ap.add_argument("--rand", type=int, default=10, help="per enrolled read: this many random other impostor reads (default 10)")
    ap.add_argument("--full", action="store_true", help="every attempt")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--blocks", type=int, default=5, help="number of 255-bit blocks (cells = 255 x blocks)")
    args = ap.parse_args()

    NBLK = args.blocks
    reads, board, kind, label = [], [], [], []
    mem, _, _ = dp.load()
    lo, hi = dp.usable_region(mem)
    acc = np.zeros((hi - lo) * 8, np.int32)
    for i in range(mem.shape[0]):
        acc += (np.unpackbits(mem[i, :, lo:hi], axis=-1).sum(axis=0) * 2 > mem.shape[1])
    alias = acc / mem.shape[0]
    cells = np.sort(np.argsort(np.abs(alias - 0.5), kind="stable")[:255 * NBLK]) + lo * 8
    assert len(cells) == 255 * NBLK
    print(f"layout: {NBLK} blocks = {len(cells)} cells, BCH(255,47) t=42")
    for i in range(mem.shape[0]):
        b = np.unpackbits(mem[i], axis=-1)[:, cells]
        reads.append(b)
        for k in range(len(b)):
            board.append(i), kind.append("dataset"), label.append(f"ds{i:02d}#{k + 1}")
    nds = mem.shape[0]
    del mem
    own = sorted(p.name for p in (ROOT / "reads").glob("*") if any(p.glob("read_*.bin")))
    print(f"own boards found in reads\\: {len(own)}")
    for k, name in enumerate(own):
        files = sorted((ROOT / "reads" / name).glob("read_*.bin"))
        b = np.stack([np.unpackbits(np.fromfile(f, np.uint8))[cells] for f in files])
        reads.append(b)
        for r in range(len(b)):
            board.append(nds + k), kind.append("own"), label.append(f"{name}#{r + 1}")
    X = np.concatenate(reads).astype(np.uint8)
    board, kind = np.array(board), np.array(kind)
    N = len(X)

    S = 2 * X.astype(np.float32) - 1
    DB = np.stack([(255 - S[:, 255 * b:255 * (b + 1)] @ S[:, 255 * b:255 * (b + 1)].T) / 2 for b in range(NBLK)]).max(axis=0)
    same = board[:, None] == board[None, :]

    rng = np.random.default_rng(args.seed)
    fe = fuzzy.FuzzyExtractor(47, NBLK)
    fuzzy.warm_up(47)
    tasks, n_gen, n_imp = [], 0, 0
    for i in range(N):
        K0, helper = fe.gen(X[i], np.random.default_rng(args.seed * 100000 + i))
        gen_js = [j for j in range(N) if j != i and board[j] == board[i]]
        imp_js = [j for j in range(N) if board[j] != board[i]]
        if not args.full:
            order = sorted(imp_js, key=lambda j: DB[i, j])
            near = order[:args.near]
            rest = order[args.near:]
            imp_js = near + list(rng.choice(rest, size=min(args.rand, len(rest)), replace=False))
        n_gen += len(gen_js)
        n_imp += len(imp_js)
        js = gen_js + imp_js
        for c in range(0, len(js), 100):
            tasks.append((i, helper, K0, js[c:c + 100]))
    total_gen = int((same & ~np.eye(N, dtype=bool)).sum())
    total_imp = N * (N - 1) - total_gen
    print(f"{N} reads enrolled one by one; real Gen once per read; real Rep attempts to run: {n_gen} genuine (of {total_gen}) + {n_imp} impostor (of {total_imp})"
          f"   [{args.workers} workers, ~25 ms each]")

    t0 = time.time()
    res = []
    with mp.Pool(args.workers, initializer=_init, initargs=(X,)) as pool:
        for k, part in enumerate(pool.imap_unordered(_run, tasks), 1):
            res += part
            if k % max(1, len(tasks) // 10) == 0:
                print(f"  {len(res)}/{n_gen + n_imp} attempts done, {time.time() - t0:.0f} s")
    print(f"done in {time.time() - t0:.0f} s")

    g = [r for r in res if board[r[0]] == board[r[1]]]
    im = [r for r in res if board[r[0]] != board[r[1]]]
    fn = [r for r in g if not r[2]]
    fp = [r for r in im if r[2]]
    print("\n================ real fuzzy extractor, every read enrolled once (single read, t = 42) ================")
    print(f"  FN (genuine, key NOT reproduced)   {len(fn)} of {len(g)}   ({100 * len(fn) / len(g):.3f}%)")
    print(f"  FP (impostor, key reproduced)      {len(fp)} of {len(im)} real impostor decodes" + (f"  of {total_imp} in total" if not args.full else ""))
    for name in ("dataset", "own"):
        gg = [r for r in g if kind[r[0]] == name]
        ff = [r for r in fn if kind[r[0]] == name]
        if gg:
            print(f"     genuine, {name}-board enrollments: FN {len(ff)} of {len(gg)}")
    cb = np.array([r[3] for r in g if r[2]])
    print(f"  genuine accepted: bits corrected mean {cb.mean():.1f}, max {cb.max()}")
    fb = np.array([r[4] for r in im])
    print(f"  impostor decodes: blocks that failed to decode, per attempt: min {fb.min()} of {NBLK}, mean {fb.mean():.2f}  ({NBLK} = no block could be decoded)")
    mism = [r for r in res if r[2] != (DB[r[0], r[1]] <= 42)]
    print(f"  agreement with the rule 'no block above 42 errors': {'all ' + str(len(res)) + ' attempts identical' if not mism else str(len(mism)) + ' MISMATCHES'}")
    near_imp = min(DB[i, j] for i, j, *_ in im)
    print(f"  closest impostor decoded: {near_imp:.0f} errors in its worst block (limit 42)")
    acc_all = 1 - (len(fn) + len(fp)) / (len(g) + len(im))
    print(f"  accuracy over the attempts run: {100 * acc_all:.4f}%")
    if fn:
        print("  genuine failures (enrolled read -> tested read: worst block):")
        for i, j, *_ in sorted(fn)[:10]:
            print(f"     {label[i]} -> {label[j]}: {DB[i, j]:.0f} errors in the worst block")

if __name__ == "__main__":
    mp.freeze_support()
    main()
