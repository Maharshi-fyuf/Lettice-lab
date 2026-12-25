"""FIPS 203 ML-KEM (Algorithms 16–21), for education and conformance tests.

Use a vetted implementation for cryptographic protection. This Python module
does not provide constant-time execution or controlled secret memory.
"""
from hashlib import sha3_256, sha3_512, shake_256
from hmac import compare_digest
from secrets import token_bytes

from . import kpke
from .encoding import is_canonical_12
from .kpke import ML_KEM_512, ML_KEM_768, ML_KEM_1024, Parameters

__all__ = [
    "ML_KEM_512", "ML_KEM_768", "ML_KEM_1024", "Parameters",
    "keygen", "encapsulate", "decapsulate",
]


def _split_key(params: Parameters, dk: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    pke_end = params.decryption_key_bytes
    ek_end = pke_end + params.encryption_key_bytes
    kpke._expect_bytes(dk, ek_end + 64, "decapsulation key")
    return dk[:pke_end], dk[pke_end:ek_end], dk[ek_end:ek_end + 32], dk[-32:]


def validate_encapsulation_key(params: Parameters, ek: bytes) -> None:
    """Raise ValueError if the public key fails the FIPS 203 input checks."""
    kpke._expect_bytes(ek, params.encryption_key_bytes, "encapsulation key")
    if any(not is_canonical_12(ek[i:i + 384]) for i in range(0, len(ek) - 32, 384)):
        raise ValueError("encapsulation key has a noncanonical coefficient")


def validate_decapsulation_key(params: Parameters, dk: bytes) -> None:
    """Check the size and embedded public-key hash required by FIPS 203."""
    _, ek, digest, _ = _split_key(params, dk)
    if not compare_digest(sha3_256(ek).digest(), digest):
        raise ValueError("decapsulation key has an inconsistent public-key hash")


def keygen_internal(params: Parameters, d: bytes, z: bytes) -> tuple[bytes, bytes]:
    """Return (encapsulation key, decapsulation key) from two 32-byte seeds."""
    kpke._expect_bytes(z, 32, "implicit rejection seed")
    ek, pke_key = kpke.keygen(params, d)
    return ek, pke_key + ek + sha3_256(ek).digest() + z


def encapsulate_internal(params: Parameters, ek: bytes, m: bytes) -> tuple[bytes, bytes]:
    """Return (shared secret, ciphertext) from a supplied 32-byte message.

    The caller supplies an already validated encapsulation key.
    """
    kpke._expect_bytes(ek, params.encryption_key_bytes, "encapsulation key")
    kpke._expect_bytes(m, 32, "encapsulation randomness")
    expanded = sha3_512(m + sha3_256(ek).digest()).digest()
    return expanded[:32], kpke.encrypt(params, ek, m, expanded[32:])


def decapsulate_internal(params: Parameters, dk: bytes, ciphertext: bytes) -> bytes:
    """Return a 32-byte key from a ciphertext and an already validated key."""
    pke_key, ek, digest, z = _split_key(params, dk)
    m = kpke.decrypt(params, pke_key, ciphertext)
    expanded = sha3_512(m + digest).digest()
    recomputed = kpke.encrypt(params, ek, m, expanded[32:])
    fallback = shake_256(z + ciphertext).digest(32)
    return expanded[:32] if compare_digest(ciphertext, recomputed) else fallback


def keygen(params: Parameters) -> tuple[bytes, bytes]:
    """Generate a key pair using operating-system randomness."""
    return keygen_internal(params, token_bytes(32), token_bytes(32))


def encapsulate(params: Parameters, ek: bytes) -> tuple[bytes, bytes]:
    """Validate the key, then return (shared secret, ciphertext)."""
    validate_encapsulation_key(params, ek)
    return encapsulate_internal(params, ek, token_bytes(32))


def decapsulate(params: Parameters, dk: bytes, ciphertext: bytes) -> bytes:
    """Validate the input encodings and return the derived shared secret."""
    kpke._expect_bytes(ciphertext, params.ciphertext_bytes, "ciphertext")
    validate_decapsulation_key(params, dk)
    return decapsulate_internal(params, dk, ciphertext)
