"""Regression tests for redacting literal credentials configured in server.headers."""

from __future__ import annotations

import unittest

from mcp_doctor.diagnostics import _collect_sensitive_values, _redact_probe_text
from mcp_doctor.models import ServerSpec


class DiagnosticsHeaderRedactionTests(unittest.TestCase):
    def test_redacts_custom_api_key_and_bearer_header_values(self) -> None:
        server = ServerSpec(
            name="remote",
            client="cursor",
            config_path=".cursor/mcp.json",
            url="https://example.com/mcp",
            headers={
                "X-API-Key": "CustomHeaderSecretValue9876",
                "Authorization": "bearer CustomBearerSecret1234",
                "Authorization-Placeholder": "Bearer ${API_TOKEN}",
            },
        )
        values = _collect_sensitive_values(server, {})
        self.assertIn("CustomHeaderSecretValue9876", values)
        self.assertIn("CustomBearerSecret1234", values)
        self.assertNotIn("${API_TOKEN}", values)

        redacted = _redact_probe_text(
            "failed auth using CustomHeaderSecretValue9876 and CustomBearerSecret1234",
            sensitive_values=values,
        )
        self.assertNotIn("CustomHeaderSecretValue9876", redacted)
        self.assertNotIn("CustomBearerSecret1234", redacted)
        self.assertIn("[REDACTED]", redacted)

    def test_skips_env_placeholder_in_headers(self) -> None:
        server = ServerSpec(
            name="remote",
            client="cursor",
            config_path=".cursor/mcp.json",
            url="https://example.com/mcp",
            headers={"X-API-Key": "${MY_API_KEY}"},
        )
        self.assertEqual(_collect_sensitive_values(server, {}), ())


if __name__ == "__main__":
    unittest.main()
