"""Primitives. K_auth is derived from two factors, the pre-shared key K_PSK and the PUF-derived key K_PUF (auth_key); the device proof
pi_D is an HMAC-SHA256 under K_auth (the verifier therefore holds K_auth, and neither factor is ever sent in a session).
Ed25519 is used only by the verifier, to sign history events."""
import hashlib
import hmac

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .canon import H, enc

FACTOR_DOMAIN = "FH-MFAz/factor/v1"
KAUTH_DOMAIN = "FH-MFAz/request-auth/v1"
KDF_SALT = b"FH-MFAz/salt/v1"
KEY_BYTES = 32

def factor_mix(k_psk: bytes, k_puf: bytes) -> bytes:
    """K_mix = H("FH-MFAz/factor/v1" || Encode(K_PSK) || Encode(K_PUF)): SHA-256 over the canonical encoding of the three parts."""
    for name, k in (("K_PSK", k_psk), ("K_PUF", k_puf)):
        if not isinstance(k, (bytes, bytearray)) or len(k) != KEY_BYTES:
            raise ValueError(f"{name} must be {KEY_BYTES} bytes")
    return H(FACTOR_DOMAIN, bytes(k_psk), bytes(k_puf))

def auth_key(k_psk: bytes, k_puf: bytes, id_d: int) -> bytes:
    """PRK    = HKDF-Extract(salt, K_mix)
    K_auth = HKDF-Expand(PRK, "FH-MFAz/request-auth/v1" || ID_D, 32)        (HKDF-SHA256)
    K_mix is an intermediate value and is not stored."""
    kdf = HKDF(algorithm=hashes.SHA256(), length=KEY_BYTES, salt=KDF_SALT, info=enc([KAUTH_DOMAIN, id_d]))
    return kdf.derive(factor_mix(k_psk, k_puf))

def mac(key: bytes, msg: bytes) -> bytes:
    """AuthProof_{K_auth}(Q) = HMAC-SHA256(K_auth, enc(Q))."""
    return hmac.new(key, msg, hashlib.sha256).digest()

def mac_verify(key: bytes, tag: bytes, msg: bytes) -> bool:
    return hmac.compare_digest(mac(key, msg), tag)

def pub_bytes(priv: Ed25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

def new_keypair():
    priv = Ed25519PrivateKey.generate()
    return priv, pub_bytes(priv)

def sign(priv: Ed25519PrivateKey, msg: bytes) -> bytes:
    return priv.sign(msg)

def verify(pk: bytes, sig: bytes, msg: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False
