"""Regression tests for safe _read_pid_file handling in benchmarks/run_probe_benchmark.py."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "benchmarks"))

import run_probe_benchmark  # noqa: E402


class BenchmarkPidFileGuardTests(unittest.TestCase):
    def test_reads_valid_regular_pid_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pid_file = Path(tmp) / "server.pid"
            pid_file.write_text("12345\n", encoding="utf-8")
            self.assertEqual(run_probe_benchmark._read_pid_file(pid_file), 12345)

    def test_refuses_symlink_pid_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "real.pid"
            target.write_text("12345\n", encoding="utf-8")
            link = Path(tmp) / "link.pid"
            link.symlink_to(target)
            with self.assertRaises(OSError):
                run_probe_benchmark._read_pid_file(link)

    def test_refuses_fifo_pid_file_without_blocking(self) -> None:
        if not hasattr(os, "mkfifo"):
            self.skipTest("mkfifo unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            fifo = Path(tmp) / "pipe.pid"
            os.mkfifo(fifo)
            with self.assertRaises(OSError):
                run_probe_benchmark._read_pid_file(fifo)

    def test_refuses_oversized_pid_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pid_file = Path(tmp) / "big.pid"
            pid_file.write_bytes(b"1" * 65)
            with self.assertRaises(ValueError):
                run_probe_benchmark._read_pid_file(pid_file)


if __name__ == "__main__":
    unittest.main()
