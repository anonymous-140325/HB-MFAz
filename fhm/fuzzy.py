"""Code-offset fuzzy extractor over BCH(255, k), block by block: (P, K0) <- Gen(W), K0 <- Rep(W', P).

Gen(w):   per block pick a random codeword c; helper P = w XOR c;  K0 = SHA-256(w)  (w packed to bytes).
Rep(w'):  c' = w' XOR P, BCH-decode to c, w = c XOR P, same R.  Rep fails (returns None) only when the BCH decoder fails.
USE_TAG = True adds a robustness tag HMAC_R(P) to the helper data (off by default, and not used by the firmware): Rep then also refuses
tampered helper data and wrong devices on the device itself. With it off, a wrong K0 is simply rejected by the verifier.

The helper data is public. It leaks up to (n - k) bits per block, so the PUF needs enough min-entropy
(see evaluation/secret_bits.py).
"""
import hashlib
import hmac
from functools import lru_cache

import numpy as np

N = 255

BCH255_T = {247: 1, 239: 2, 231: 3, 223: 4, 215: 5, 207: 6, 199: 7, 191: 8, 187: 9, 179: 10, 171: 11,
            163: 12, 155: 13, 147: 14, 139: 15, 131: 18, 123: 19, 115: 21, 107: 22, 99: 23, 91: 25,
            87: 26, 79: 27, 71: 29, 63: 30, 55: 31, 47: 42, 45: 43, 37: 45, 29: 47, 21: 55, 13: 59, 9: 63}

USE_TAG = False

@lru_cache(maxsize=None)
def _bch(k):
    import galois
    return galois.BCH(N, k)

def warm_up(k: int) -> float:
    """Builds the BCH code and JIT-compiles the decoder (a Python/numba start-up cost). Returns seconds."""
    import time
    import galois
    t0 = time.perf_counter()
    bch = _bch(k)
    msg = galois.GF2(np.zeros((1, k), dtype=np.uint8))
    bch.decode(bch.encode(msg), output="codeword", errors=True)
    return time.perf_counter() - t0

def _derive(w: np.ndarray) -> bytes:
    return hashlib.sha256(np.packbits(w.astype(np.uint8)).tobytes()).digest()

def _tag(R: bytes, k: int, blocks: int, helper_packed: bytes) -> bytes:
    return hmac.new(R, b"helper|%d|%d|" % (k, blocks) + helper_packed, hashlib.sha256).digest()

class FuzzyExtractor:
    def __init__(self, k: int, blocks: int):
        if k not in BCH255_T:
            raise ValueError(f"no BCH(255,{k})")
        self.k, self.t, self.blocks = k, BCH255_T[k], blocks
        self.n_bits = blocks * N

    def gen(self, w: np.ndarray, rng=None):
        import galois
        w = np.asarray(w, dtype=np.uint8)
        if w.size != self.n_bits:
            raise ValueError(f"expected {self.n_bits} bits, got {w.size}")
        rng = rng or np.random.default_rng()
        msgs = rng.integers(0, 2, size=(self.blocks, self.k), dtype=np.uint8)
        codewords = np.asarray(_bch(self.k).encode(galois.GF2(msgs)), dtype=np.uint8)
        P = np.bitwise_xor(w.reshape(self.blocks, N), codewords)
        packed = np.packbits(P, axis=1).tobytes()
        R = _derive(w)
        helper = {"n": N, "k": self.k, "blocks": self.blocks, "helper": packed.hex()}
        if USE_TAG:
            helper["tag"] = _tag(R, self.k, self.blocks, packed).hex()
        return R, helper

    @staticmethod
    def rep(w_noisy: np.ndarray, helper: dict):
        import galois
        w_noisy = np.asarray(w_noisy, dtype=np.uint8)
        k, blocks = int(helper["k"]), int(helper["blocks"])
        info = {"corrected_bits": None, "failed_blocks": None, "reason": None}
        if w_noisy.size != blocks * N:
            info["reason"] = "response length mismatch"
            return None, info
        packed = bytes.fromhex(helper["helper"])
        P = np.unpackbits(np.frombuffer(packed, dtype=np.uint8).reshape(blocks, 32), axis=1)[:, :N]
        received = np.bitwise_xor(w_noisy.reshape(blocks, N), P)
        decoded, nerr = _bch(k).decode(galois.GF2(received), output="codeword", errors=True)
        nerr = np.asarray(nerr)
        failed = int((nerr < 0).sum())
        info["failed_blocks"] = failed
        info["corrected_bits"] = int(nerr[nerr >= 0].sum())
        if failed:
            info["reason"] = f"{failed} block(s) exceeded the correction capability"
            return None, info
        w = np.bitwise_xor(np.asarray(decoded, dtype=np.uint8), P).reshape(-1)
        R = _derive(w)
        if USE_TAG and not hmac.compare_digest(_tag(R, k, blocks, packed), bytes.fromhex(helper["tag"])):
            info["reason"] = "helper-data check failed (tampered data or wrong device)"
            return None, info
        return R, info
