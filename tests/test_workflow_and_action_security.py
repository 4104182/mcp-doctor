"""Offline security guards for action.yml and GitHub Actions workflows."""
from __future__ import annotations

import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class WorkflowAndActionSecurityTests(unittest.TestCase):
    def test_composite_action_does_not_interpolate_inputs_in_shell(self) -> None:
        text = (ROOT / "action.yml").read_text(encoding="utf-8")
        for expr in ("inputs.path", "inputs.token-budget", "inputs.strict", "inputs.probe"):
            self.assertIn(f"${{{{ {expr} }}}}", text)
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith(("INPUT_", "ACTION_PATH:")):
                continue
            self.assertNotIn("${{ inputs.", line)
            self.assertNotIn("${{ github.action_path }}", line)

    def test_all_workflows_have_timeout_permissions_and_no_persisted_credentials(self) -> None:
        workflows = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
        self.assertGreaterEqual(len(workflows), 4)
        for wf in workflows:
            with self.subTest(workflow=wf.name):
                text = wf.read_text(encoding="utf-8")
                self.assertIn("permissions:", text)
                self.assertIn("timeout-minutes:", text)
                self.assertIn("persist-credentials: false", text)


if __name__ == "__main__":
    unittest.main()
