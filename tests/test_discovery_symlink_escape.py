"""Regression tests preventing symlinked config files/parents from escaping root."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mcp_doctor.discovery import discover_config_files, load_config_file  # noqa: E402


class DiscoverySymlinkEscapeTests(unittest.TestCase):
    def test_discover_skips_symlink_config_and_symlink_parent_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "project"
            outside = Path(tmp) / "outside"
            root.mkdir()
            outside.mkdir()

            payload = json.dumps({"mcpServers": {"ext": {"command": "echo"}}})
            outside_cfg = outside / "mcp.json"
            outside_cfg.write_text(payload, encoding="utf-8")

            # Direct symlink file at .mcp.json
            (root / ".mcp.json").symlink_to(outside_cfg)
            # Symlinked parent directory .cursor -> outside
            (root / ".cursor").symlink_to(outside, target_is_directory=True)
            # Valid regular config at .vscode/mcp.json
            vscode_dir = root / ".vscode"
            vscode_dir.mkdir()
            valid_cfg = vscode_dir / "mcp.json"
            valid_cfg.write_text(json.dumps({"servers": {}}), encoding="utf-8")

            found = discover_config_files(root)
            self.assertEqual(found, [valid_cfg])

    def test_load_config_refuses_symlink_parent_dir_under_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "project"
            outside = Path(tmp) / "outside"
            root.mkdir()
            outside.mkdir()

            outside_cfg = outside / "mcp.json"
            outside_cfg.write_text(
                json.dumps({"mcpServers": {"ext": {"command": "echo"}}}),
                encoding="utf-8",
            )
            (root / ".cursor").symlink_to(outside, target_is_directory=True)

            specs, findings = load_config_file(root / ".cursor" / "mcp.json", root=root)
            self.assertEqual(specs, [])
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].code, "MCP001")
            self.assertIn("symlink", findings[0].message.lower())


if __name__ == "__main__":
    unittest.main()
