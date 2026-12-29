"""Tests for MCP Compatibility Observatory and offline demo CLI."""

import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mcp_doctor.cli import main
from mcp_doctor.observatory import run_observatory


class TestObservatoryAndDemo(unittest.TestCase):
    def test_observatory_verifies_all_reference_profiles_and_writes_html(self) -> None:
        entries = run_observatory()
        self.assertGreaterEqual(len(entries), 9)
        self.assertTrue(all(e.matched_expectation for e in entries), msg=entries)

        with tempfile.TemporaryDirectory() as tmp:
            html_out = Path(tmp) / "observatory.html"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = main(["observatory", "--json", "--html", str(html_out)])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(len(payload["profiles"]), len(entries))
            html_text = html_out.read_text(encoding="utf-8")
            self.assertIn("MCP Compatibility Observatory", html_text)
            self.assertIn("spec-2025-11-25-paginated", html_text)

    def test_demo_command_runs_offline_and_prints_caught_issues(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            html_out = Path(tmp) / "demo.html"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = main(["demo", "--html", str(html_out)])
            self.assertEqual(rc, 0)
            out = buf.getvalue()
            self.assertIn("MCP003", out)
            self.assertIn("[REDACTED]", out)
            self.assertTrue(html_out.exists())


if __name__ == "__main__":
    unittest.main()
