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

## 03. ML-KEM (planned)

- Implement deterministic internal key generation, encapsulation, and decapsulation from FIPS 203.
- Add public randomness-backed wrappers and required key/ciphertext validation.
- Test implicit rejection and malformed input handling.

Acceptance: shared secrets match on valid encapsulations for all parameter sets, and altered ciphertexts trigger the specified fallback output.

## 04. NIST vector evidence (planned)

- Pin a revision of the official ACVP Server sample corpus and record source metadata.
- Match key generation and encapsulation outputs byte-for-byte.
- Check decapsulation and key-check cases, where present.
- Report per-parameter-set case counts, failures, and exact reproduction instructions.

Acceptance: no mismatches on every documented supported sample case. Distinguish vector matching from formal cryptographic validation.

## 05. Timing side-channel lab (planned)

- Build an isolated synthetic experiment inspired by secret-dependent division latency; it must not target outside systems or process real secrets.
- State the leakage model and measurement methodology.
- Evaluate the relationship between simulated execution cost and synthetic secret classes.
- Replace the deliberately variable-cost operation, verify functional equivalence, and compare the same measurements before and after.

Acceptance: reproducible plots or statistics demonstrate the difference in the defined simulation, with explicit caveats that ordinary Python is not guaranteed constant-time.

## 06. Reproducibility and report (planned)

- Publish architecture notes and experimental limitations.
- Add automated tests, a minimal demonstration, and a final research write-up.
- Document supported Python versions, vector source revision, and exact commands.
- Only then use the evidence-backed project claims in a CV.
