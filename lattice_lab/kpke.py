"""Internal K-PKE algorithms (FIPS 203, section 5).

These deterministic primitives are educational building blocks of ML-KEM,
not a standalone secure encryption API or constant-time implementation.
"""
from dataclasses import dataclass
from hashlib import sha3_512
from collections.abc import Sequence

from .encoding import byte_decode, byte_encode, compress, decompress
from .ring import N, Poly, add, sub, ntt, inverse_ntt, mul_ntt
from .sampling import prf, sample_ntt, sample_poly_cbd


@dataclass(frozen=True)
class Parameters:
    k: int
    eta1: int
    eta2: int
    du: int
    dv: int

    def __post_init__(self) -> None:
        if (self.k, self.eta1, self.eta2, self.du, self.dv) not in {
            (2, 3, 2, 10, 4), (3, 2, 2, 10, 4), (4, 2, 2, 11, 5)
        }:
            raise ValueError("unsupported FIPS 203 parameter set")

    @property
    def encryption_key_bytes(self) -> int:
        return 384 * self.k + 32

    @property
    def decryption_key_bytes(self) -> int:
        return 384 * self.k

    @property
    def ciphertext_bytes(self) -> int:
        return 32 * (self.du * self.k + self.dv)


ML_KEM_512 = Parameters(2, 3, 2, 10, 4)
ML_KEM_768 = Parameters(3, 2, 2, 10, 4)
ML_KEM_1024 = Parameters(4, 2, 2, 11, 5)
Vector = tuple[Poly, ...]
Matrix = tuple[Vector, ...]


def _expect_bytes(data: bytes, size: int, name: str) -> None:
    if not isinstance(data, bytes) or len(data) != size:
        raise ValueError(f"{name} must be {size} bytes")


def expand_matrix(seed: bytes, k: int) -> Matrix:
    """Expand A_hat[row][column] from rho || column || row."""
    _expect_bytes(seed, 32, "matrix seed")
    if k not in (2, 3, 4):
        raise ValueError("unsupported module dimension")
    return tuple(tuple(sample_ntt(seed + bytes((j, i))) for j in range(k))
                 for i in range(k))


def transpose(matrix: Matrix) -> Matrix:
    if not matrix or not matrix[0] or any(len(row) != len(matrix[0]) for row in matrix):
        raise ValueError("matrix must be nonempty and rectangular")
    return tuple(tuple(column) for column in zip(*matrix))


def dot_ntt(a: Sequence[Poly], b: Sequence[Poly]) -> Poly:
    """Inner product of equally sized polynomial vectors in the NTT domain."""
    if not a or len(a) != len(b):
        raise ValueError("vector dimensions do not match")
    result = (0,) * N
    for left, right in zip(a, b):
        result = add(result, mul_ntt(left, right))
    return result


def matvec_ntt(matrix: Matrix, vector: Vector) -> Vector:
    if not matrix:
        raise ValueError("matrix must not be empty")
    return tuple(dot_ntt(row, vector) for row in matrix)


def _noise(seed: bytes, first_nonce: int, count: int, eta: int) -> Vector:
    return tuple(sample_poly_cbd(prf(seed, first_nonce + i, eta), eta)
                 for i in range(count))


def _decode_vector(data: bytes, width: int, count: int) -> Vector:
    size = 32 * width
    _expect_bytes(data, size * count, "encoded vector")
    return tuple(byte_decode(data[i * size:(i + 1) * size], width)
                 for i in range(count))


def _encode_vector(vector: Vector, width: int) -> bytes:
    return b"".join(byte_encode(poly, width) for poly in vector)


def _compress_poly(poly: Poly, width: int) -> Poly:
    return tuple(compress(x, width) for x in poly)


def _decompress_poly(poly: Poly, width: int) -> Poly:
    return tuple(decompress(x, width) for x in poly)


def keygen(params: Parameters, seed: bytes) -> tuple[bytes, bytes]:
    """Deterministic K-PKE key generation from a 32-byte seed (Algorithm 13)."""
    _expect_bytes(seed, 32, "key generation seed")
    expanded = sha3_512(seed + bytes((params.k,))).digest()
    rho, sigma = expanded[:32], expanded[32:]
    matrix = expand_matrix(rho, params.k)
    s_hat = tuple(ntt(p) for p in _noise(sigma, 0, params.k, params.eta1))
    e_hat = tuple(ntt(p) for p in _noise(sigma, params.k, params.k, params.eta1))
    t_hat = tuple(add(x, y) for x, y in zip(matvec_ntt(matrix, s_hat), e_hat))
    return _encode_vector(t_hat, 12) + rho, _encode_vector(s_hat, 12)


def encrypt(params: Parameters, ek: bytes, message: bytes, coins: bytes) -> bytes:
    """Encrypt one 32-byte message with explicit randomness (Algorithm 14)."""
    _expect_bytes(ek, params.encryption_key_bytes, "encryption key")
    _expect_bytes(message, 32, "message")
    _expect_bytes(coins, 32, "encryption randomness")
    t_hat = _decode_vector(ek[:-32], 12, params.k)
    matrix = expand_matrix(ek[-32:], params.k)
    y_hat = tuple(ntt(p) for p in _noise(coins, 0, params.k, params.eta1))
    e1 = _noise(coins, params.k, params.k, params.eta2)
    e2 = _noise(coins, 2 * params.k, 1, params.eta2)[0]
    u = tuple(add(inverse_ntt(x), e)
              for x, e in zip(matvec_ntt(transpose(matrix), y_hat), e1))
    mu = _decompress_poly(byte_decode(message, 1), 1)
    v = add(add(inverse_ntt(dot_ntt(t_hat, y_hat)), e2), mu)
    c1 = _encode_vector(tuple(_compress_poly(p, params.du) for p in u), params.du)
    return c1 + byte_encode(_compress_poly(v, params.dv), params.dv)


def decrypt(params: Parameters, dk: bytes, ciphertext: bytes) -> bytes:
    """Recover a 32-byte message from a K-PKE ciphertext (Algorithm 15)."""
    _expect_bytes(dk, params.decryption_key_bytes, "decryption key")
    _expect_bytes(ciphertext, params.ciphertext_bytes, "ciphertext")
    split = 32 * params.du * params.k
    u = tuple(_decompress_poly(p, params.du)
              for p in _decode_vector(ciphertext[:split], params.du, params.k))
    v = _decompress_poly(byte_decode(ciphertext[split:], params.dv), params.dv)
    s_hat = _decode_vector(dk, 12, params.k)
    w = sub(v, inverse_ntt(dot_ntt(s_hat, tuple(ntt(p) for p in u))))
    return byte_encode(_compress_poly(w, 1), 1)
