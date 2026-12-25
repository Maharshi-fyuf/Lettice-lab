"""Local K-PKE checks, including independent coefficient-domain arithmetic."""
import random
import unittest
from hashlib import sha3_512

from lattice_lab.encoding import byte_decode, byte_encode, compress, decompress
from lattice_lab.kpke import (
    ML_KEM_512, ML_KEM_768, ML_KEM_1024, Parameters,
    encrypt, decrypt, keygen, expand_matrix, transpose, dot_ntt, matvec_ntt,
)
from lattice_lab.ring import N, add, inverse_ntt, mul_schoolbook, ntt
from lattice_lab.sampling import prf, sample_ntt, sample_poly_cbd

SETS = (ML_KEM_512, ML_KEM_768, ML_KEM_1024)


def coefficient_dot(a, b):
    result = (0,) * N
    for left, right in zip(a, b):
        result = add(result, mul_schoolbook(left, right))
    return result


class KPKETests(unittest.TestCase):
    def test_standard_lengths(self):
        for p, sizes in zip(SETS, ((800, 768, 768), (1184, 1152, 1088), (1568, 1536, 1568))):
            self.assertEqual((p.encryption_key_bytes, p.decryption_key_bytes, p.ciphertext_bytes), sizes)
        with self.assertRaises(ValueError):
            Parameters(2, 2, 2, 10, 4)

    def test_matrix_indices_and_transposition(self):
        seed = bytes(range(32))
        for p in SETS:
            matrix = expand_matrix(seed, p.k)
            self.assertEqual(len(matrix), p.k)
            for i in range(p.k):
                for j in range(p.k):
                    self.assertEqual(matrix[i][j], sample_ntt(seed + bytes((j, i))))
                    self.assertEqual(transpose(matrix)[j][i], matrix[i][j])
            self.assertNotEqual(matrix[0][1], matrix[1][0])

    def test_shape_checks(self):
        zero = (0,) * N
        for a, b in (((), ()), ((zero,), (zero, zero))):
            with self.assertRaises(ValueError):
                dot_ntt(a, b)
        with self.assertRaises(ValueError):
            transpose(((zero,), (zero, zero)))
        with self.assertRaises(ValueError):
            matvec_ntt((), (zero,))

    def test_keygen_against_schoolbook_relation(self):
        seed = bytes(range(32))
        for p in SETS:
            ek, dk = keygen(p, seed)
            rho_sigma = sha3_512(seed + bytes([p.k])).digest()
            rho, sigma = rho_sigma[:32], rho_sigma[32:]
            s = tuple(sample_poly_cbd(prf(sigma, i, p.eta1), p.eta1)
                      for i in range(p.k))
            e = tuple(sample_poly_cbd(prf(sigma, p.k + i, p.eta1), p.eta1)
                      for i in range(p.k))
            a = tuple(tuple(inverse_ntt(sample_ntt(rho + bytes((j, i))))
                            for j in range(p.k)) for i in range(p.k))
            expected_t = tuple(ntt(add(coefficient_dot(row, s), noise))
                               for row, noise in zip(a, e))
            self.assertEqual(ek, b"".join(byte_encode(x, 12) for x in expected_t) + rho)
            self.assertEqual(dk, b"".join(byte_encode(ntt(x), 12) for x in s))

    def test_ciphertext_against_schoolbook_relation(self):
        seed, coins, msg = bytes(range(32)), bytes(32), bytes(range(32, 64))
        for p in SETS:
            ek, _ = keygen(p, seed)
            rho = ek[-32:]
            t = tuple(inverse_ntt(byte_decode(ek[i*384:(i+1)*384], 12)) for i in range(p.k))
            y = tuple(sample_poly_cbd(prf(coins, i, p.eta1), p.eta1) for i in range(p.k))
            e1 = tuple(sample_poly_cbd(prf(coins, p.k+i, p.eta2), p.eta2) for i in range(p.k))
            e2 = sample_poly_cbd(prf(coins, 2*p.k, p.eta2), p.eta2)
            mu = tuple(decompress(bit, 1) for bit in byte_decode(msg, 1))
            # Directly expand the columns of A, without the implementation's transpose.
            u = tuple(add(coefficient_dot(tuple(inverse_ntt(sample_ntt(rho+bytes((i, j))))
                                                 for j in range(p.k)), y), e1[i])
                      for i in range(p.k))
            v = add(add(coefficient_dot(t, y), e2), mu)
            expected = (b"".join(byte_encode(tuple(compress(x, p.du) for x in poly), p.du)
                                 for poly in u)
                        + byte_encode(tuple(compress(x, p.dv) for x in v), p.dv))
            self.assertEqual(encrypt(p, ek, msg, coins), expected)

    def test_deterministic_and_randomized_round_trips(self):
        rng = random.Random(203)
        for p in SETS:
            for i in range(10):
                seed, coins = rng.randbytes(32), rng.randbytes(32)
                msg = (bytes(32), bytes([255])*32)[i] if i < 2 else rng.randbytes(32)
                ek, dk = keygen(p, seed)
                self.assertEqual((ek, dk), keygen(p, seed))
                c = encrypt(p, ek, msg, coins)
                self.assertEqual(c, encrypt(p, ek, msg, coins))
                self.assertEqual(len(c), p.ciphertext_bytes)
                self.assertEqual(decrypt(p, dk, c), msg)

    def test_bad_input_lengths(self):
        for p in SETS:
            ek, dk = keygen(p, bytes(32))
            c = encrypt(p, ek, bytes(32), bytes(32))
            invalid = (
                (keygen, (p, bytes(31))),
                (encrypt, (p, ek[:-1], bytes(32), bytes(32))),
                (encrypt, (p, ek, bytes(31), bytes(32))),
                (encrypt, (p, ek, bytes(32), bytes(33))),
                (decrypt, (p, dk[:-1], c)),
                (decrypt, (p, dk, c + b"\x00")),
            )
            for method, args in invalid:
                with self.assertRaises(ValueError):
                    method(*args)
