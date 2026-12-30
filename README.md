# Lettice Lab

An educational, from-scratch Python implementation of the module-lattice key encapsulation mechanism (ML-KEM) standardized in NIST FIPS 203.

**Status:** ML-KEM-512, ML-KEM-768 and ML-KEM-1024 pass all 240 cases in two pinned public NIST ACVP sample vector sets.

## What is implemented

| Component | Status |
|---|---|
| Modular polynomial arithmetic in Z_3329[X]/(X^256 + 1) | Implemented |
| Forward and inverse NTT, quadratic pair multiplication | Implemented |
| Coefficient encoding, decoding and compression | Implemented |
| SHAKE-backed uniform rejection and centered-binomial sampling | Implemented |
| K-PKE key generation, encryption and decryption | Implemented |
| ML-KEM key generation, encapsulation and decapsulation | Implemented |
| Official NIST ACVP test-vector verification | Implemented |
| Public-label timing demonstration | Implemented |

## Reproduce the local tests

Requires Python 3.10+; core dependencies are only the Python standard library.

```sh
python -m unittest discover -s tests -v
```

The test suite uses negacyclic schoolbook multiplication and direct quadratic polynomial remainders as independent oracles for the NTT. It also checks bit packing against independently constructed bit sequences, exact-rational compression against every field coefficient, canonical 12-bit representations, and sampling against independent bit-level reference calculations.

The internal K-PKE tests cover all three FIPS 203 parameter sets, 30 deterministic seeded round trips, key/ciphertext sizes, invalid input lengths, and comparison of key and ciphertext arithmetic against schoolbook multiplication in the ordinary coefficient domain.

## Use the educational API

```python
from lattice_lab.mlkem import ML_KEM_768, keygen, encapsulate, decapsulate

ek, dk = keygen(ML_KEM_768)
sender_key, ciphertext = encapsulate(ML_KEM_768, ek)
receiver_key = decapsulate(ML_KEM_768, dk, ciphertext)
assert sender_key == receiver_key
```

The public wrappers draw fresh randomness from the operating system and check
input lengths, encapsulation-key canonical encoding and the embedded
decapsulation-key hash. Decapsulation derives an implicit rejection key for
inconsistent, correctly sized ciphertexts. The deterministic internal functions
are used for tests.

## Run a package self-check

Install the educational package, then run a functional round trip:

```sh
python -m pip install .
python -m lattice_lab
python -m lattice_lab --parameter-set 768
```

The CLI returns JSON with the independently specified FIPS 203 key and
ciphertext sizes, matching shared-secret checks, and an exit status of 0 only
when all requested checks pass. It never prints key or shared-secret bytes.
The operating-system randomness and successful API round trip are not a
substitute for independent NIST vectors. CI also builds the wheel, installs
it, and checks it outside the source tree.

## Verify NIST samples

```sh
python scripts/verify_acvp.py
```

The verifier downloads four exact prompt and expected-result JSON files from the
[public NIST ACVP Server corpus at revision `3adf083`](https://github.com/usnistgov/ACVP-Server/tree/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files),
checks their SHA-256 digests, and pairs groups and cases by ID. Each parameter
set passes 25 key generation, 25 encapsulation, 10 decapsulation, 10
encapsulation-key check, and 10 decapsulation-key check cases. To run offline,
use `--vectors DIRECTORY` with the pinned files named `keyGen-prompt.json`,
`keyGen-expectedResults.json`, `encapDecap-prompt.json`, and
`encapDecap-expectedResults.json`. The script records the source paths and digests.

## Measure local runtime

```sh
python scripts/benchmark.py --warmup 10 --samples 100 > /tmp/lettice-lab-benchmark.csv
python scripts/toy_work.py
```

The public API benchmark reports process-visible hardware, OS, Python, Git
revision, key and ciphertext sizes, and median and nearest-rank p95 wall time.
When run from a source archive or without Git, provenance fields read
`unknown` rather than stopping the benchmark or claiming a clean checkout.
It measures successful operations. Encapsulation reuses one public key and
decapsulation reuses one valid ciphertext per parameter set. Both include
their public API input checks. Correctness results are reported separately.

The independent toy program compares two loops over public display labels.
It contrasts early exit with visiting every character and reports batch timing.
Python interpreter behavior and shared-machine load can affect either loop. The
toy measurements do not assess ML-KEM timing or establish constant-time behavior.

## Roadmap

See [docs/roadmap.md](docs/roadmap.md) for the milestone acceptance criteria and how results will be documented.

## Security boundary

This is an educational laboratory, for education. Use a vetted cryptographic library in production. Python arithmetic, branching, memory management, and interpreter behavior do not offer a constant-time guarantee. Do not deploy this code to protect secrets.

## Standards

- [NIST FIPS 203 (final)](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST ACVP ML-KEM test descriptions](https://github.com/usnistgov/ACVP/blob/master/src/ml-kem/sections/04-testtypes.adoc)
- [NIST ACVP Server sample vectors](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files)

Passing these samples establishes functional agreement for the tested inputs. Formal NIST validation requires a separate process.
