import csv
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from lattice_lab import __main__ as cli
from scripts import benchmark

ROOT = Path(__file__).resolve().parents[1]


class PackageSelfCheckTests(unittest.TestCase):
    def test_all_parameter_sets(self):
        output = StringIO()
        with redirect_stdout(output):
            self.assertEqual(cli.main([]), 0)
        report = json.loads(output.getvalue())
        self.assertTrue(report["passed"])
        self.assertEqual([x["parameter_set"] for x in report["results"]],
                         ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"])
        self.assertTrue(all(x["sizes_ok"] and x["round_trip_ok"] for x in report["results"]))
        self.assertTrue(all(x["shared_secret_bytes"] == 32 for x in report["results"]))

    def test_single_parameter_set_and_failure_exit(self):
        output = StringIO()
        with redirect_stdout(output):
            self.assertEqual(cli.main(["--parameter-set", "768"]), 0)
        self.assertEqual(len(json.loads(output.getvalue())["results"]), 1)
        with patch.object(cli.mlkem, "decapsulate", return_value=b""), redirect_stdout(StringIO()):
            self.assertEqual(cli.main(["--parameter-set", "512"]), 1)

    def test_invalid_parameter_set(self):
        result = subprocess.run(
            [sys.executable, "-m", "lattice_lab", "--parameter-set", "bad"],
            cwd=ROOT, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 2)


class BenchmarkPortabilityTests(unittest.TestCase):
    def test_source_archive_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shutil.copytree(ROOT / "lattice_lab", root / "lattice_lab", ignore=shutil.ignore_patterns("__pycache__"))
            (root / "scripts").mkdir()
            shutil.copyfile(ROOT / "scripts" / "benchmark.py", root / "scripts" / "benchmark.py")
            result = subprocess.run(
                [sys.executable, str(root / "scripts" / "benchmark.py"), "--warmup", "0", "--samples", "20"],
                cwd=root, capture_output=True, text=True, check=True,
            )
        rows = list(csv.DictReader(StringIO(result.stdout)))
        self.assertEqual(len(rows), 9)
        self.assertEqual({r["revision"] for r in rows}, {"unknown"})
        self.assertEqual({r["dirty"] for r in rows}, {"unknown"})
        self.assertTrue(all(float(r["median_ms"]) >= 0 for r in rows))

    def test_missing_git_and_nested_unrelated_repository(self):
        with patch.object(benchmark.subprocess, "check_output", side_effect=FileNotFoundError):
            self.assertEqual(benchmark.source_metadata(ROOT), ("unknown", "unknown"))
        with patch.object(benchmark.subprocess, "check_output", return_value=str(ROOT.parent)):
            self.assertEqual(benchmark.source_metadata(ROOT), ("unknown", "unknown"))

    def test_checkout_metadata(self):
        with patch.object(benchmark.subprocess, "check_output", side_effect=[str(ROOT), "abc", " M README.md"]):
            self.assertEqual(benchmark.source_metadata(ROOT), ("abc", True))
        with patch.object(benchmark.subprocess, "check_output", side_effect=[str(ROOT), "abc", OSError()]):
            self.assertEqual(benchmark.source_metadata(ROOT), ("abc", "unknown"))

    def test_affinity_failure(self):
        with patch.object(benchmark.os, "sched_getaffinity", side_effect=OSError, create=True), \
             patch.object(benchmark.os, "cpu_count", return_value=4):
            self.assertEqual(benchmark.visible_cpus(), 4)


if __name__ == "__main__":
    unittest.main()
