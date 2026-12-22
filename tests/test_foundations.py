"""Tests intentionally use independent arithmetic and bit-level oracles."""
import random
import unittest
from fractions import Fraction
from hashlib import shake_128, shake_256

from lattice_lab.encoding import byte_encode, byte_decode, compress, decompress, is_canonical_12
from lattice_lab.ring import N, Q, ZETA, add, sub, bitrev7, ntt, inverse_ntt, mul_schoolbook, mul_ntt
from lattice_lab.sampling import sample_ntt, sample_poly_cbd, prf


def mono(i: int, value: int = 1) -> tuple[int, ...]:
    return tuple(value if j == i else 0 for j in range(N))


class RingTests(unittest.TestCase):
    def test_ring_wrap(self):
        self.assertEqual(mul_schoolbook(mono(255), mono(1)), mono(0, Q - 1))
        self.assertEqual(mul_schoolbook(mono(255), mono(255)), mono(254, Q - 1))

    def test_add_sub_and_reduction(self):
        self.assertEqual(add(mono(0, -1), mono(0)), mono(0, 0))
        self.assertEqual(sub(mono(0, 0), mono(0)), mono(0, Q - 1))

    def test_roots(self):
        self.assertEqual(pow(ZETA, 256, Q), 1)
        self.assertEqual(pow(ZETA, 128, Q), Q - 1)
        self.assertEqual(bitrev7(1), 64)

    def test_ntt_round_trip(self):
        rng = random.Random(203)
        for a in [mono(0), mono(255), (Q - 1,) * N] + [
            tuple(rng.randrange(Q) for _ in range(N)) for _ in range(10)
        ]:
            self.assertEqual(inverse_ntt(ntt(a)), a)

    def test_ntt_matches_direct_quadratic_remainders(self):
        rng = random.Random(7)
        a = [rng.randrange(Q) for _ in range(N)]
        expected = []
        for i in range(128):
            gamma = pow(ZETA, 2 * int(f"{i:07b}"[::-1], 2) + 1, Q)
            expected.extend(
                sum(a[2*j + parity] * pow(gamma, j, Q) for j in range(128)) % Q
                for parity in (0, 1)
            )
        self.assertEqual(ntt(a), tuple(expected))

    def test_ntt_product_vs_schoolbook(self):
        rng = random.Random(103)
        pairs = [(mono(255), mono(1)), (mono(0), (Q - 1,) * N)]
        pairs += [
            (tuple(rng.randrange(Q) for _ in range(N)),
             tuple(rng.randrange(Q) for _ in range(N)))
            for _ in range(8)
        ]
        for a, b in pairs:
            self.assertEqual(inverse_ntt(mul_ntt(ntt(a), ntt(b))), mul_schoolbook(a, b))

    def test_bad_shape(self):
        with self.assertRaises(ValueError):
            ntt([1] * 255)


class EncodingTests(unittest.TestCase):
    def test_pack_all_widths(self):
        rng = random.Random(42)
        for d in range(1, 13):
            limit = Q if d == 12 else 1 << d
            values = tuple(rng.randrange(limit) for _ in range(N))
            # Independent bit-by-bit layout oracle.
            bits = [(x >> j) & 1 for x in values for j in range(d)]
            expected = bytes(sum(bits[i+j] << j for j in range(8)) for i in range(0, len(bits), 8))
            self.assertEqual(byte_encode(values, d), expected)
            self.assertEqual(byte_decode(expected, d), values)

    def test_noncanonical_d12(self):
        data = (4095).to_bytes(384, "little")
        self.assertEqual(byte_decode(data, 12)[0], 4095 % Q)
        self.assertFalse(is_canonical_12(data))
        self.assertTrue(is_canonical_12(byte_encode(mono(0, Q - 1), 12)))

    def test_compression_exhaustively(self):
        for d in range(1, 12):
            for x in range(Q):
                value = Fraction((1 << d) * x, Q) + Fraction(1, 2)
                expected = (value.numerator // value.denominator) % (1 << d)
                self.assertEqual(compress(x, d), expected)
            for y in range(1 << d):
                value = Fraction(Q * y, 1 << d) + Fraction(1, 2)
                self.assertEqual(decompress(y, d), value.numerator // value.denominator)

    def test_invalid_encoding(self):
        with self.assertRaises(ValueError):
            byte_decode(b"", 12)
        with self.assertRaises(ValueError):
            byte_encode(mono(0, Q), 12)
        with self.assertRaises(ValueError):
            compress(0, 12)


class SamplingTests(unittest.TestCase):
    def test_ntt_sampling_matches_independent_stream(self):
        for i in range(4):
            seed = bytes(range(32)) + bytes([i, 2])
            data = shake_128(seed).digest(4096)
            bits = int.from_bytes(data, "little")
            candidates = [(bits >> j) & 4095 for j in range(0, len(data)*8 - 11, 12)]
            expected = tuple(x for x in candidates if x < Q)[:N]
            self.assertEqual(sample_ntt(seed), expected)

    def test_ntt_sampling_requires_extension(self):
        # Find a deterministic seed that consumes more than the first 504 bytes.
        seed = next(bytes([i]) * 34 for i in range(256)
                    if sum((int.from_bytes(shake_128(bytes([i])*34).digest(504), "little") >> j & 4095) < Q
                           for j in range(0, 504*8, 12)) < N)
        data = shake_128(seed).digest(2048)
        raw = int.from_bytes(data, "little")
        self.assertEqual(sample_ntt(seed), tuple(x for j in range(0, 2048*8-11, 12)
                        if (x := (raw >> j) & 4095) < Q)[:N])

    def test_cbd_bit_oracle(self):
        rng = random.Random(91)
        for eta in (2, 3):
            data = bytes(rng.randrange(256) for _ in range(64 * eta))
            bits = [(b >> j) & 1 for b in data for j in range(8)]
            expected = tuple((sum(bits[2*eta*i:2*eta*i+eta]) -
                              sum(bits[2*eta*i+eta:2*eta*(i+1)])) % Q for i in range(N))
            self.assertEqual(sample_poly_cbd(data, eta), expected)
            self.assertEqual(sample_poly_cbd(bytes(64*eta), eta), (0,) * N)

    def test_prf(self):
        self.assertEqual(prf(bytes(32), 9, 3), shake_256(bytes(32) + b"\x09").digest(192))

    def test_bad_sampling_inputs(self):
        with self.assertRaises(ValueError):
            sample_ntt(b"")
        with self.assertRaises(ValueError):
            sample_poly_cbd(bytes(128), 3)
        with self.assertRaises(ValueError):
            prf(bytes(32), 256, 2)


if __name__ == "__main__":
    unittest.main()
