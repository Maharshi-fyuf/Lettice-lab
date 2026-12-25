"""Verify the complete pinned public NIST ACVP Server ML-KEM sample sets."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys
from urllib.request import urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lattice_lab import mlkem

REVISION = "3adf0837732eab0f801b387692b2db2166687208"
BASE_URL = f"https://raw.githubusercontent.com/usnistgov/ACVP-Server/{REVISION}/gen-val/json-files"
HASHES = {
    ("keyGen", "prompt"): "41fba17a98bd1f1964b0aadc5ea0c719a25c2a147a953a8671e55a5008363fec",
    ("keyGen", "expectedResults"): "f88e02c023e01202529f4701fcfd81426ba6a074c0d2a64df044fbadf01e170f",
    ("encapDecap", "prompt"): "ace9bd00814c71c9b1043438533c28c81f57b880d795ff1ab0d0b5a5edc2f29d",
    ("encapDecap", "expectedResults"): "47709884b4d8b462f5fa7de8b5f88a06b9a774e223c55f32c004351c65fcf122",
}
PARAMETERS = {
    "ML-KEM-512": mlkem.ML_KEM_512,
    "ML-KEM-768": mlkem.ML_KEM_768,
    "ML-KEM-1024": mlkem.ML_KEM_1024,
}
EXPECTED_COUNTS = {
    "keyGen": 25, "encapsulation": 25, "decapsulation": 10,
    "encapsulationKeyCheck": 10, "decapsulationKeyCheck": 10,
}


def load_vector(mode, part, directory):
    expected_hash = HASHES[mode, part]
    if directory is None:
        url = f"{BASE_URL}/ML-KEM-{mode}-FIPS203/{part}.json"
        with urlopen(url, timeout=30) as response:
            raw = response.read(4_000_000)
    else:
        raw = (directory / f"{mode}-{part}.json").read_bytes()
    if sha256(raw).hexdigest() != expected_hash:
        raise ValueError(f"Unexpected SHA-256 for {mode}/{part}")
    return json.loads(raw)


def key_is_valid(validator, params, key):
    try:
        validator(params, key)
    except ValueError:
        return False
    return True


def matches(function, params, case, result):
    def supplied(name):
        return bytes.fromhex(case[name])

    def expected(name):
        return bytes.fromhex(result[name])

    if function == "keyGen":
        ek, dk = mlkem.keygen_internal(params, supplied("d"), supplied("z"))
        return (ek, dk) == (expected("ek"), expected("dk"))
    if function == "encapsulation":
        ek = supplied("ek")
        mlkem.validate_encapsulation_key(params, ek)
        key, ciphertext = mlkem.encapsulate_internal(params, ek, supplied("m"))
        return (key, ciphertext) == (expected("k"), expected("c"))
    if function == "decapsulation":
        return mlkem.decapsulate(params, supplied("dk"), supplied("c")) == expected("k")
    if function == "encapsulationKeyCheck":
        return key_is_valid(mlkem.validate_encapsulation_key, params, supplied("ek")) is result["testPassed"]
    if function == "decapsulationKeyCheck":
        return key_is_valid(mlkem.validate_decapsulation_key, params, supplied("dk")) is result["testPassed"]
    raise ValueError(f"Unrecognized test function {function}")


def verify(directory):
    counts = Counter()
    for mode in ("keyGen", "encapDecap"):
        prompts = load_vector(mode, "prompt", directory)
        answers = load_vector(mode, "expectedResults", directory)
        answer_groups = {group["tgId"]: group for group in answers["testGroups"]}
        for group in prompts["testGroups"]:
            group_id = group["tgId"]
            label = group["parameterSet"]
            function = group.get("function", mode)
            expected = {case["tcId"]: case for case in answer_groups.pop(group_id)["tests"]}
            for case in group["tests"]:
                case_id = case["tcId"]
                if not matches(function, PARAMETERS[label], case, expected.pop(case_id)):
                    raise ValueError(f"Mismatch: {label}/{function}, group {group_id}, case {case_id}")
                counts[label, function] += 1
            if expected:
                raise ValueError(f"Unmatched responses in {mode} group {group_id}")
        if answer_groups:
            raise ValueError(f"Unmatched {mode} groups")
    if counts != {(label, function): count for label in PARAMETERS
                  for function, count in EXPECTED_COUNTS.items()}:
        raise ValueError(f"Incomplete coverage: {counts}")
    for label in PARAMETERS:
        results = ", ".join(f"{name} {counts[label, name]}" for name in EXPECTED_COUNTS)
        print(f"{label}: {results}")
    print(f"Passed {sum(counts.values())} ACVP sample cases at {REVISION}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vectors", type=Path, help="Offline directory containing the four pinned JSON files")
    verify(parser.parse_args().vectors)
