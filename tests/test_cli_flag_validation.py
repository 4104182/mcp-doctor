"""Regression tests for CLI numeric flag validation."""

from __future__ import annotations

import unittest

from mcp_doctor.cli import build_parser


class CliFlagValidationTests(unittest.TestCase):
    def test_rejects_invalid_timeout_values(self) -> None:
        parser = build_parser()
        for cmd in ("check", "scan"):
            extra = ["dummy.json"] if cmd == "scan" else ["."]
            for bad in ("0", "-1", "nan", "inf", "-inf"):
                with self.subTest(cmd=cmd, timeout=bad):
                    with self.assertRaises(SystemExit) as ctx:
                        parser.parse_args([cmd, *extra, "--timeout", bad])
                    self.assertEqual(ctx.exception.code, 2)

    def test_rejects_non_positive_integer_limits(self) -> None:
        parser = build_parser()
        flags = (
            "--token-budget",
            "--max-output-bytes",
            "--max-stderr-bytes",
            "--max-line-bytes",
            "--max-pages",
            "--max-tools",
        )
        for cmd in ("check", "scan"):
            extra = ["dummy.json"] if cmd == "scan" else ["."]
            for flag in flags:
                for bad in ("0", "-5"):
                    with self.subTest(cmd=cmd, flag=flag, value=bad):
                        with self.assertRaises(SystemExit) as ctx:
                            parser.parse_args([cmd, *extra, flag, bad])
                        self.assertEqual(ctx.exception.code, 2)

    def test_accepts_positive_numeric_flags(self) -> None:
        parser = build_parser()
        args = parser.parse_args(
            [
                "check",
                ".",
                "--timeout",
                "2.5",
                "--token-budget",
                "100",
                "--max-output-bytes",
                "1024",
                "--max-stderr-bytes",
                "256",
                "--max-line-bytes",
                "512",
                "--max-pages",
                "3",
                "--max-tools",
                "10",
            ]
        )
        self.assertEqual(args.timeout, 2.5)
        self.assertEqual(args.token_budget, 100)
        self.assertEqual(args.max_pages, 3)


if __name__ == "__main__":
    unittest.main()
