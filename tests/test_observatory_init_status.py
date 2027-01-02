"""Regression test for initialization status reporting in mcp_doctor.observatory."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mcp_doctor import observatory  # noqa: E402
from mcp_doctor.models import ProbeResult  # noqa: E402


class ObservatoryInitStatusTests(unittest.TestCase):
    def test_spec_2024_11_05_reports_fail_when_initialize_fails(self) -> None:
        def _fake_probe(spec, *, limits=None):
            if spec.name == "spec-2024-11-05":
                return (
                    ProbeResult(
                        server=spec.name,
                        ok=False,
                        latency_ms=10.0,
                        error="Timed out waiting for initialize response.",
                    ),
                    [],
                )
            return (
                ProbeResult(
                    server=spec.name,
                    ok=True,
                    latency_ms=5.0,
                    protocol_version="2024-11-05",
                    tool_count=1,
                ),
                [],
            )

        with mock.patch.object(observatory, "probe_stdio_server", side_effect=_fake_probe):
            entries = observatory.run_observatory()

        by_profile = {entry.profile: entry for entry in entries}
        spec_entry = by_profile["spec-2024-11-05"]
        self.assertFalse(spec_entry.probe_ok)
        self.assertFalse(spec_entry.matched_expectation)
        self.assertEqual(spec_entry.initialization, "Fail")


if __name__ == "__main__":
    unittest.main()
