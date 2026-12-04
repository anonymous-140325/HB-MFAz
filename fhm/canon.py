"""Unambiguous (canonical) encoding: every value is  tag | 4-byte length | body.

Strings, integers, bytes, lists and string-keyed dicts (sorted by key) are supported. Anything else (floats, None, bool)
is refused, so two different tuples can never encode to the same bytes.
"""
import hashlib
import struct

def enc(x) -> bytes:
    if isinstance(x, bool) or x is None or isinstance(x, float):
        raise ValueError(f"cannot canonically encode {type(x).__name__}")
    if isinstance(x, str):
        t, b = b"s", x.encode("utf-8")
    elif isinstance(x, int):
        t, b = b"i", str(x).encode()
    elif isinstance(x, (bytes, bytearray)):
        t, b = b"b", bytes(x)
    elif isinstance(x, (list, tuple)):
        t, b = b"l", b"".join(enc(i) for i in x)
    elif isinstance(x, dict):
        if not all(isinstance(k, str) for k in x):
            raise ValueError("dict keys must be strings")
        t, b = b"d", b"".join(enc(k) + enc(x[k]) for k in sorted(x))
    else:
        raise ValueError(f"cannot canonically encode {type(x).__name__}")
    return t + struct.pack(">I", len(b)) + b

def H(*parts) -> bytes:
    """Collision-resistant hash over the canonical encoding of the parts."""
    return hashlib.sha256(enc(list(parts))).digest()
