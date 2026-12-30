"""Run an educational round-trip check of the installed ML-KEM package."""
import argparse
import json
import sys

from . import mlkem

SETS = {
    "512": (mlkem.ML_KEM_512, (800, 1632, 768)),
    "768": (mlkem.ML_KEM_768, (1184, 2400, 1088)),
    "1024": (mlkem.ML_KEM_1024, (1568, 3168, 1568)),
}


def check(label):
    params, expected = SETS[label]
    ek, dk = mlkem.keygen(params)
    sender, ciphertext = mlkem.encapsulate(params, ek)
    receiver = mlkem.decapsulate(params, dk, ciphertext)
    sizes = (len(ek), len(dk), len(ciphertext))
    return {
        "parameter_set": f"ML-KEM-{label}",
        "encapsulation_key_bytes": sizes[0],
        "decapsulation_key_bytes": sizes[1],
        "ciphertext_bytes": sizes[2],
        "shared_secret_bytes": len(sender),
        "round_trip_ok": sender == receiver and len(sender) == 32,
        "sizes_ok": sizes == expected,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parameter-set", choices=("all", *SETS), default="all")
    args = parser.parse_args(argv)
    labels = SETS if args.parameter_set == "all" else (args.parameter_set,)
    results = [check(label) for label in labels]
    passed = all(row["round_trip_ok"] and row["sizes_ok"] for row in results)
    print(json.dumps({
        "passed": passed,
        "scope": "Educational functional self-check; not NIST validation or timing assurance.",
        "results": results,
    }, indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
