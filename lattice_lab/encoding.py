"""Bit packing and integer-only compression (FIPS 203, section 4.2)."""
from collections.abc import Sequence
from .ring import N, Q


def _width(d: int, limit: int) -> None:
    if not 1 <= d <= limit:
        raise ValueError(f"bit width must be in [1, {limit}]")


def byte_encode(values: Sequence[int], d: int) -> bytes:
    """Pack 256 integers into 32*d bytes, least-significant bit first."""
    _width(d, 12)
    modulus = Q if d == 12 else 1 << d
    if len(values) != N or any(not 0 <= x < modulus for x in values):
        raise ValueError("invalid coefficient array for requested width")
    packed = sum(x << (i * d) for i, x in enumerate(values))
    return packed.to_bytes(32 * d, "little")


def byte_decode(data: bytes, d: int) -> tuple[int, ...]:
    """Decode the coefficients; at d=12, reduce to the field modulo q."""
    _width(d, 12)
    if len(data) != 32 * d:
        raise ValueError(f"expected {32 * d} bytes")
    packed = int.from_bytes(data, "little")
    mask = (1 << d) - 1
    modulus = Q if d == 12 else 1 << d
    return tuple(((packed >> (i * d)) & mask) % modulus for i in range(N))


def is_canonical_12(data: bytes) -> bool:
    """Detect noncanonical 12-bit encodings for encapsulation-key checks."""
    return len(data) == 384 and byte_encode(byte_decode(data, 12), 12) == data


def compress(x: int, d: int) -> int:
    """Round 2^d * x / q to the nearest integer, modulo 2^d."""
    _width(d, 11)
    if not 0 <= x < Q:
        raise ValueError("coefficient is outside Z_q")
    return (((x << d) + Q // 2) // Q) & ((1 << d) - 1)


def decompress(y: int, d: int) -> int:
    """Round q * y / 2^d to the nearest integer; ties round upward."""
    _width(d, 11)
    if not 0 <= y < (1 << d):
        raise ValueError("compressed coefficient is outside range")
    return (Q * y + (1 << (d - 1))) >> d
