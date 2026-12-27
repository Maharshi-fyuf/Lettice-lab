"""Measure local Python ML-KEM latency and write a CSV summary to stdout."""
import argparse
import csv
import math
import os
from pathlib import Path
import platform
from statistics import median
import subprocess
import sys
from time import perf_counter_ns

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lattice_lab import mlkem


def cpu_model():
    proc = Path("/proc/cpuinfo")
    try:
        for line in proc.read_text().splitlines():
            name, _, value = line.partition(":")
            if name.strip() == "model name":
                return value.strip()
    except OSError:
        pass
    return platform.processor() or platform.machine()


def source_metadata(root):
    """Return Git provenance or honest unknowns for source archives."""
    def git(*args):
        return subprocess.check_output(
            ["git", *args], cwd=root, text=True, stderr=subprocess.DEVNULL,
        ).strip()

    try:
        if Path(git("rev-parse", "--show-toplevel")).resolve() != root.resolve():
            return "unknown", "unknown"
        revision = git("rev-parse", "HEAD")
    except (OSError, subprocess.CalledProcessError):
        return "unknown", "unknown"
    try:
        dirty = bool(git("status", "--porcelain"))
    except (OSError, subprocess.CalledProcessError):
        dirty = "unknown"
    return revision, dirty


def visible_cpus():
    try:
        return len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        return os.cpu_count()


def measurements(operation, warmups, samples):
    for _ in range(warmups):
        operation()
    elapsed = []
    for _ in range(samples):
        start = perf_counter_ns()
        operation()
        elapsed.append(perf_counter_ns() - start)
    elapsed.sort()
    p95_index = math.ceil(0.95 * samples) - 1
    return round(median(elapsed) / 1e6, 6), round(elapsed[p95_index] / 1e6, 6)


def run(warmups, samples):
    root = Path(__file__).resolve().parents[1]
    revision, dirty = source_metadata(root)
    writer = csv.writer(sys.stdout)
    writer.writerow([
        "revision", "dirty", "cpu", "logical_cpus_visible", "os", "python",
        "parameter_set", "operation", "warmups", "samples", "median_ms", "p95_ms",
        "encapsulation_key_bytes", "decapsulation_key_bytes", "ciphertext_bytes",
    ])
    common = (
        revision, dirty, cpu_model(), visible_cpus(),
        platform.platform(), f"{platform.python_implementation()} {platform.python_version()}",
    )
    for label, params in (("ML-KEM-512", mlkem.ML_KEM_512), ("ML-KEM-768", mlkem.ML_KEM_768),
                          ("ML-KEM-1024", mlkem.ML_KEM_1024)):
        ek, dk = mlkem.keygen(params)
        key, ciphertext = mlkem.encapsulate(params, ek)
        if mlkem.decapsulate(params, dk, ciphertext) != key:
            raise RuntimeError(f"Benchmark fixture failed to round-trip: {label}")
        operations = {
            "keygen": lambda: mlkem.keygen(params),
            "encapsulation": lambda: mlkem.encapsulate(params, ek),
            "decapsulation": lambda: mlkem.decapsulate(params, dk, ciphertext),
        }
        for name, operation in operations.items():
            med, p95 = measurements(operation, warmups, samples)
            writer.writerow((*common, label, name, warmups, samples, med, p95,
                             len(ek), len(dk), len(ciphertext)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--warmup", type=int, default=10)
    parser.add_argument("--samples", type=int, default=100)
    args = parser.parse_args()
    if args.warmup < 0 or args.samples < 20:
        parser.error("use nonnegative warmups and at least 20 measured repetitions")
    run(args.warmup, args.samples)
