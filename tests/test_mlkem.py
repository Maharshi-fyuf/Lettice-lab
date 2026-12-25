from hashlib import shake_256
import unittest
from unittest.mock import patch

from lattice_lab import mlkem

SETS = (mlkem.ML_KEM_512, mlkem.ML_KEM_768, mlkem.ML_KEM_1024)


class MLKEMTests(unittest.TestCase):
    def test_sizes_roundtrip_and_implicit_rejection(self):
        sizes = ((800, 1632, 768), (1184, 2400, 1088), (1568, 3168, 1568))
        for params, expected in zip(SETS, sizes):
            with self.subTest(k=params.k):
                z = bytes(range(32))
                ek, dk = mlkem.keygen_internal(params, bytes(32), z)
                key, ct = mlkem.encapsulate_internal(params, ek, bytes([55]) * 32)
                self.assertEqual((len(ek), len(dk), len(ct)), expected)
                self.assertEqual(len(key), 32)
                self.assertEqual(mlkem.decapsulate(params, dk, ct), key)
                changed = bytes([ct[0] ^ 1]) + ct[1:]
                self.assertEqual(mlkem.decapsulate(params, dk, changed),
                                 shake_256(z + changed).digest(32))

    def test_public_wrappers_take_fresh_randomness(self):
        params = mlkem.ML_KEM_768
        d, z, m = (bytes([byte]) * 32 for byte in (3, 4, 5))
        with patch.object(mlkem, "token_bytes", side_effect=[d, z, m]) as random:
            ek, dk = mlkem.keygen(params)
            key, ct = mlkem.encapsulate(params, ek)
        self.assertEqual([call.args for call in random.call_args_list], [(32,)] * 3)
        self.assertEqual((ek, dk), mlkem.keygen_internal(params, d, z))
        self.assertEqual((key, ct), mlkem.encapsulate_internal(params, ek, m))

    def test_key_and_ciphertext_checks(self):
        for params in SETS:
            with self.subTest(k=params.k):
                ek, dk = mlkem.keygen_internal(params, bytes(32), bytes(32))
                ct = bytes(params.ciphertext_bytes)
                noncanonical = b"\xff" + bytes([ek[1] | 15]) + ek[2:]
                corrupted_hash = dk[:-64] + bytes([dk[-64] ^ 1]) + dk[-63:]
                for bad_key in (ek[:-1], bytearray(ek), noncanonical):
                    with self.assertRaises(ValueError):
                        mlkem.encapsulate(params, bad_key)
                for bad_key in (dk[:-1], bytearray(dk), corrupted_hash):
                    with self.assertRaises(ValueError):
                        mlkem.decapsulate(params, bad_key, ct)
                for bad_ct in (ct[:-1], ct + b"\0", bytearray(ct)):
                    with self.assertRaises(ValueError):
                        mlkem.decapsulate(params, dk, bad_ct)


if __name__ == "__main__":
    unittest.main()
