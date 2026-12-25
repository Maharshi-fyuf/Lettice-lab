# Lettice Lab

An educational, from-scratch Python implementation of the module-lattice key encapsulation mechanism (ML-KEM) standardized in NIST FIPS 203, with a future side-channel experiment.

**Status:** mathematical foundations and internal K-PKE implemented and locally tested. No complete KEM, official vector pass, security certification, or timing resistance is claimed yet.

## What is implemented

| Component | Status |
|---|---|
| Modular polynomial arithmetic in Z_3329[X]/(X^256 + 1) | Implemented |
| Forward and inverse NTT, quadratic pair multiplication | Implemented |
| Coefficient encoding, decoding and compression | Implemented |
| SHAKE-backed uniform rejection and centered-binomial sampling | Implemented |
| K-PKE key generation, encryption and decryption | Implemented |
| ML-KEM key generation, encapsulation and decapsulation | Planned |
| Official NIST ACVP test-vector verification | Planned |
| Controlled timing leakage experiment and mitigation | Planned |

## Reproduce the local tests

Requires Python 3.10+; core dependencies are only the Python standard library.

```sh
python -m unittest discover -s tests -v
```

The test suite uses negacyclic schoolbook multiplication and direct quadratic polynomial remainders as independent oracles for the NTT. It also checks bit packing against independently constructed bit sequences, exact-rational compression against every field coefficient, canonical 12-bit representations, and sampling against independent bit-level reference calculations.

The internal K-PKE tests cover all three FIPS 203 parameter sets, 30 deterministic seeded round trips, key/ciphertext sizes, invalid input lengths, and comparison of key and ciphertext arithmetic against schoolbook multiplication in the ordinary coefficient domain. Official ACVP vector verification remains a separate milestone.

## Roadmap

See [docs/roadmap.md](docs/roadmap.md) for the milestone acceptance criteria and how results will be documented.

## Security boundary

This is an educational laboratory, not a production cryptographic library. Python arithmetic, branching, memory management, and interpreter behavior do not offer a constant-time guarantee. Do not deploy this code to protect secrets. Future deliberately vulnerable experiments will be isolated from the normal implementation and use synthetic data only.

## Standards

- [NIST FIPS 203 (final)](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST ACVP ML-KEM test descriptions](https://github.com/usnistgov/ACVP/blob/master/src/ml-kem/sections/04-testtypes.adoc)
- [NIST ACVP Server sample vectors](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files)

Passing the public sample vectors will be evidence of functional conformance on those cases, not an official NIST validation or security assurance.
