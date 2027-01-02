"""Regression tests for case-insensitive Bearer prefix handling in header secret checks."""

from __future__ import annotations

import unittest

from mcp_doctor.models import ServerSpec
from mcp_doctor.rules import audit_servers


class RulesBearerCaseTests(unittest.TestCase):
    def test_lowercase_and_uppercase_bearer_env_refs_not_flagged(self) -> None:
        for header_val in ("bearer ${API_TOKEN}", "BEARER ${API_TOKEN}", "Bearer   ${API_TOKEN}"):
            with self.subTest(header_val=header_val):
                server = ServerSpec(
                    name="remote",
                    client="cursor",
                    config_path=".cursor/mcp.json",
                    url="https://example.com/mcp",
                    headers={"Authorization": header_val},
                )
                findings = audit_servers([server], check_binaries=False)
                self.assertEqual([f for f in findings if f.code == "MCP003"], [])

    def test_lowercase_bearer_literal_still_flagged(self) -> None:
        server = ServerSpec(
            name="remote",
            client="cursor",
            config_path=".cursor/mcp.json",
            url="https://example.com/mcp",
            headers={"Authorization": "bearer literal-secret-token-value"},
        )
        findings = audit_servers([server], check_binaries=False)
        self.assertEqual(len([f for f in findings if f.code == "MCP003"]), 1)


if __name__ == "__main__":
    unittest.main()
