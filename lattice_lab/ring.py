"""Arithmetic in Z_q[X]/(X^256 + 1), and the ML-KEM NTT domain.

FIPS 203, sections 2.4 and 4.3, algorithms 9-12.
This is readable reference code, not constant-time cryptography.
"""
from collections.abc import Sequence

N = 256
Q = 3329
ZETA = 17
Poly = tuple[int, ...]


def polynomial(values: Sequence[int]) -> Poly:
    """Return exactly 256 coefficients represented modulo q."""
    if len(values) != N:
        raise ValueError(f"expected {N} coefficients, got {len(values)}")
    return tuple(value % Q for value in values)


def add(a: Sequence[int], b: Sequence[int]) -> Poly:
    return tuple((x + y) % Q for x, y in zip(polynomial(a), polynomial(b)))


def sub(a: Sequence[int], b: Sequence[int]) -> Poly:
    return tuple((x - y) % Q for x, y in zip(polynomial(a), polynomial(b)))


def mul_schoolbook(a: Sequence[int], b: Sequence[int]) -> Poly:
    """Independent, O(n^2) multiplication oracle with negacyclic reduction."""
    a, b = polynomial(a), polynomial(b)
    result = [0] * N
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            index = i + j
            if index < N:
                result[index] += x * y
            else:
                result[index - N] -= x * y  # X^256 == -1
    return polynomial(result)


def bitrev7(value: int) -> int:
    if not 0 <= value < 128:
        raise ValueError("expected a seven-bit integer")
    result = 0
    for _ in range(7):
        result = (result << 1) | (value & 1)
        value >>= 1
    return result


# Derive constants instead of importing a reference implementation's tables.
TWIDDLES = tuple(pow(ZETA, bitrev7(i), Q) for i in range(128))
GAMMAS = tuple(pow(ZETA, 2 * bitrev7(i) + 1, Q) for i in range(128))
INV_128 = pow(128, -1, Q)


def ntt(a: Sequence[int]) -> Poly:
    """Map a polynomial to the 128 quadratic residue components."""
    out = list(polynomial(a))
    index = 1
    length = N // 2
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta = TWIDDLES[index]
            index += 1
            for j in range(start, start + length):
                t = zeta * out[j + length]
                out[j + length] = (out[j] - t) % Q
                out[j] = (out[j] + t) % Q
        length //= 2
    return tuple(out)


def inverse_ntt(a_hat: Sequence[int]) -> Poly:
    """Recover ordinary polynomial coefficients from their NTT form."""
    out = list(polynomial(a_hat))
    index = 127
    length = 2
    while length <= N // 2:
        for start in range(0, N, 2 * length):
            zeta = TWIDDLES[index]
            index -= 1
            for j in range(start, start + length):
                t = out[j]
                out[j] = (t + out[j + length]) % Q
                out[j + length] = (zeta * (out[j + length] - t)) % Q
        length *= 2
    return tuple((x * INV_128) % Q for x in out)


def mul_ntt(a_hat: Sequence[int], b_hat: Sequence[int]) -> Poly:
    """Multiply NTT-domain pairs modulo X^2 - gamma, not scalar-wise."""
    a, b = polynomial(a_hat), polynomial(b_hat)
    result = [0] * N
    for i, gamma in enumerate(GAMMAS):
        j = 2 * i
        a0, a1 = a[j], a[j + 1]
        b0, b1 = b[j], b[j + 1]
        result[j] = (a0 * b0 + gamma * a1 * b1) % Q
        result[j + 1] = (a0 * b1 + a1 * b0) % Q
    return tuple(result)
