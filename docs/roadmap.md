# Research roadmap

The project advances through reproducible milestones rather than activity for its own sake. Every completed milestone records a test command, observed results, and known limitations.

## 01. Mathematical foundation (complete)

- Implement arithmetic over the ML-KEM negacyclic polynomial ring.
- Derive twiddle and base multiplication constants from the primitive root.
- Test the forward/inverse transform against direct polynomial remainder calculations and schoolbook multiplication.
- Implement and test FIPS 203 bit encoding, compression, rejection sampling and centered-binomial sampling.

Evidence: all 16 foundation unit tests passed on Python 3.12.10. These are locally authored tests, not official vectors.

## 02. K-PKE (complete)

- Add the three standard parameter sets and shape-aware polynomial vector/matrix operations.
- Implement the internal K-PKE key generation, encryption, and decryption.
- Test deterministic inputs, byte lengths, transposition, and randomized round trips.

Evidence (25 Dec 2026): 23 local unit tests passed, including 30 seeded round trips across the three parameter sets, negative length/shape tests, and independent schoolbook key and ciphertext arithmetic checks. Run `python -m unittest discover -s tests -v`. This is not official ACVP vector verification. K-PKE remains internal, not a standalone production encryption API.

## 03. ML-KEM (complete)

Implemented Algorithms 16–21 for all three parameter sets, including randomized
public wrappers, deterministic internals, key and ciphertext checks, and
implicit rejection. Run `python -m unittest discover -s tests -v`.

## 04. NIST vector evidence (complete)

`python scripts/verify_acvp.py` verifies all 240 cases in the two pinned
FIPS203 sample sets. The verifier checks the exact file hashes, joins by IDs,
and requires the expected counts for every function and parameter set.

## 05. Public-label work and timing demonstration (complete)

`python scripts/toy_work.py` compares early exit and full traversal for public,
fixed-length display labels. It randomizes batch order with a reproducible seed.
The example illustrates how input-dependent work can change runtime in a toy
program. It offers no timing assurance for Python or ML-KEM.

## 06. Reproducibility

The test workflow covers Python 3.10 and 3.12. The benchmark reports local
Python runtime separately from NIST sample agreement.
