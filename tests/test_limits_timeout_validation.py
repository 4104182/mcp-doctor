"""Regression tests for _effective_timeout input validation in mcp_doctor.limits."""

from __future__ import annotations

import math
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mcp_doctor.limits import _effective_timeout  # noqa: E402


class EffectiveTimeoutValidationTests(unittest.TestCase):
    def test_rejects_non_numeric_and_non_finite_values_with_value_error(self) -> None:
        for bad in (True, False, None, "5", "abc", [], {}, math.nan, math.inf, -math.inf):
            with self.subTest(value=bad):
                with self.assertRaises(ValueError):
                    _effective_timeout(bad)  # type: ignore[arg-type]

    def test_accepts_int_and_float_and_clamps_floor(self) -> None:
        self.assertEqual(_effective_timeout(0), 0.05)
        self.assertEqual(_effective_timeout(-3.0), 0.05)
        self.assertEqual(_effective_timeout(2), 2.0)
        self.assertIsInstance(_effective_timeout(2), float)
        self.assertEqual(_effective_timeout(1.5), 1.5)


if __name__ == "__main__":
    unittest.main()
