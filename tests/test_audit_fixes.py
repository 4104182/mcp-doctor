import os
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from mcp_doctor import cli, discovery, limits
from mcp_doctor.models import Finding


class AuditFixesTests(unittest.TestCase):
    def test_effective_timeout_rejects_non_finite(self) -> None:
        for bad in (float("inf"), float("-inf"), float("nan"), True):
            with self.assertRaises(ValueError):
                limits._effective_timeout(bad)
        self.assertEqual(limits._effective_timeout(0.01), 0.05)
        self.assertEqual(limits._effective_timeout(2.5), 2.5)

    def test_github_annotations_escape_newlines_in_file_path(self) -> None:
        f = Finding(
            code="MCP001",
            severity="error",
            message="bad",
            file="cfg\n::error::injected\r.json",
            line=1,
        )
        out = cli._format_github_annotations([f])
        self.assertNotIn("\n", out)
        self.assertNotIn("\r", out)
        self.assertIn("cfg%0A%3A%3Aerror%3A%3Ainjected%0D.json", out)

    def test_load_config_file_handles_missing_and_fifo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            missing = pathlib.Path(td) / "missing.json"
            specs, findings = discovery.load_config_file(missing, root=pathlib.Path(td))
            self.assertEqual(specs, [])
            self.assertTrue(findings)
            self.assertEqual(findings[0].code, "MCP001")

            if hasattr(os, "mkfifo"):
                fifo = pathlib.Path(td) / "pipe.json"
                os.mkfifo(fifo)
                specs, findings = discovery.load_config_file(fifo, root=pathlib.Path(td))
                self.assertEqual(specs, [])
                self.assertTrue(findings)
                self.assertEqual(findings[0].code, "MCP001")
                self.assertIn("non-regular", findings[0].message)


if __name__ == "__main__":
    unittest.main()
