"""Measure two ways to count mismatches in public, synthetic display labels."""
import math
import random
from statistics import median
from time import perf_counter_ns

REFERENCE = "A" * 64
LABELS = {"first": "B" + "A" * 63, "last": "A" * 63 + "B", "equal": REFERENCE}


def first_mismatch(label):
    for left, right in zip(label, REFERENCE):
        if left != right:
            return False
    return True


def full_scan(label):
    mismatches = 0
    for left, right in zip(label, REFERENCE):
        mismatches += left != right
    return mismatches == 0


def main():
    rng = random.Random(203)
    cases = [(method, name) for method in (first_mismatch, full_scan) for name in LABELS]
    samples = {case: [] for case in cases}
    for epoch in range(220):
        rng.shuffle(cases)
        for method, name in cases:
            label = LABELS[name]
            start = perf_counter_ns()
            for _ in range(200):
                actual = method(label)
            elapsed = (perf_counter_ns() - start) / 200
            if actual != (name == "equal"):
                raise AssertionError(f"Incorrect result for {name}")
            if epoch >= 20:
                samples[method, name].append(elapsed)
    print("method,label,samples,calls_per_sample,median_ns_per_call,p95_ns_per_call")
    for (method, name), values in samples.items():
        p95 = sorted(values)[math.ceil(0.95 * len(values)) - 1]
        print(f"{method.__name__},{name},{len(values)},200,{median(values):.1f},{p95:.1f}")


if __name__ == "__main__":
    main()
