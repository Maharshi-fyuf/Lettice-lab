"""SHAKE-backed sampling for ML-KEM (FIPS 203, algorithms 7 and 8)."""
from hashlib import shake_128, shake_256
from .ring import N, Q, Poly


def sample_ntt(seed_and_indices: bytes) -> Poly:
    """Sample a uniform NTT-domain polynomial via 12-bit rejection."""
    if len(seed_and_indices) != 34:
        raise ValueError("SampleNTT requires a 32-byte seed and two indices")
    xof = shake_128(seed_and_indices)
    # hashlib.digest returns a prefix, not a stateful stream. Extend the
    # requested prefix and only consume bytes that have not been processed.
    size, offset = 504, 0   # 3 SHAKE128 rate blocks, divisible by 3
    result: list[int] = []
    while len(result) < N:
        data = xof.digest(size)
        for j in range(offset, size, 3):
            a = data[j] | ((data[j + 1] & 15) << 8)
            b = (data[j + 1] >> 4) | (data[j + 2] << 4)
            for candidate in (a, b):
                if candidate < Q:
                    result.append(candidate)
                    if len(result) == N:
                        return tuple(result)
        offset, size = size, size * 2
    return tuple(result)


def sample_poly_cbd(data: bytes, eta: int) -> Poly:
    """Map 64*eta bytes into centered-binomial coefficients modulo q."""
    if eta not in (2, 3) or len(data) != 64 * eta:
        raise ValueError("CBD requires eta in {2, 3} and 64*eta bytes")
    bits = int.from_bytes(data, "little")
    mask = (1 << eta) - 1
    result = []
    for i in range(N):
        offset = 2 * eta * i
        x = ((bits >> offset) & mask).bit_count()
        y = ((bits >> (offset + eta)) & mask).bit_count()
        result.append((x - y) % Q)
    return tuple(result)


def prf(seed: bytes, nonce: int, eta: int) -> bytes:
    """FIPS 203 PRF: SHAKE256(seed || nonce), 64*eta bytes."""
    if len(seed) != 32 or not 0 <= nonce <= 255 or eta not in (2, 3):
        raise ValueError("invalid PRF parameters")
    return shake_256(seed + bytes([nonce])).digest(64 * eta)
