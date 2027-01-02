from __future__ import annotations

import json
import unittest

from mcp_doctor.models import ProbeResult


class ProbeResultSerializationTests(unittest.TestCase):
    def test_to_dict_sanitizes_nonfinite_latency_ms_for_strict_json(self) -> None:
        for value in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(value=value):
                payload = ProbeResult(server="demo", ok=True, latency_ms=value).to_dict()
                self.assertEqual(payload["latency_ms"], 0.0)
                encoded = json.dumps(payload, allow_nan=False)
                self.assertIn('"latency_ms": 0.0', encoded)

    def test_to_dict_rounds_finite_latency_ms(self) -> None:
        payload = ProbeResult(server="demo", ok=True, latency_ms=12.3456).to_dict()
        self.assertEqual(payload["latency_ms"], 12.35)


if __name__ == "__main__":
    unittest.main()
