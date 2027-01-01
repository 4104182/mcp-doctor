import pathlib
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from mcp_doctor import discovery


class BoundedReadsTests(unittest.TestCase):
    def test_parse_config_rejects_oversized_file(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = pathlib.Path(td) / "mcp.json"
            cfg.write_bytes(b"{" + b" " * 2048 + b"}")
            with mock.patch.object(discovery, "MAX_CONFIG_BYTES", 1024, create=True):
                specs, findings = discovery.load_config_file(cfg, root=pathlib.Path(td))
            self.assertEqual(specs, [])
            self.assertTrue(findings)
            self.assertEqual(findings[0].code, "MCP001")

    def test_parse_config_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            real = pathlib.Path(td) / "real.json"
            real.write_text('{"mcpServers":{}}', encoding="utf-8")
            link = pathlib.Path(td) / "mcp.json"
            link.symlink_to(real)
            specs, findings = discovery.load_config_file(link, root=pathlib.Path(td))
            self.assertEqual(specs, [])
            self.assertTrue(findings)
            self.assertEqual(findings[0].code, "MCP001")


if __name__ == "__main__":
    unittest.main()
