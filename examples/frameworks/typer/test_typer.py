import json
import pathlib
import subprocess
import unittest

from argstop_typer import ArgStopApp


class ArgStopTyperTest(unittest.TestCase):
    def setUp(self) -> None:
        self.app = ArgStopApp("repo-cli", "0.1.0")

        @self.app.command("status", effect="read", reversible="yes", idempotent=True)
        def status() -> None:
            pass

        @self.app.command(
            "push",
            effect="write",
            reversible="partial",
            confirm=True,
            static_net=["https://github.com"],
            host_handles=["git-credential"],
        )
        def push(remote: str, branch: str) -> None:
            pass

    def test_contract_matches_v1_schema_fields(self) -> None:
        contract = self.app.export_contract()
        self.assertEqual(contract["schema_version"], "https://argstop.dev/contract/v1")
        self.assertEqual(contract["tool"], "repo-cli")
        self.assertIn("status", contract["commands"])
        self.assertTrue(contract["commands"]["push"]["requires_confirmation"])

    def test_plan_confirm_gate(self) -> None:
        argv = ["repo-cli", "push", "origin", "main"]
        decision, rc, payload = self.app.evaluate(
            "push",
            {"remote": "origin", "branch": "main"},
            argv,
            env={"AGENT_MODE": "1", "AGENT_PLAN": "1"},
        )
        self.assertEqual((decision, rc), ("plan", 0))
        intent = json.loads(payload)

        decision_deny, rc_deny, err_raw = self.app.evaluate(
            "push",
            {"remote": "origin", "branch": "main"},
            argv,
            env={"AGENT_MODE": "1", "ARGSTOP_APPROVAL_VERIFY_KEY": "00" * 32},
        )
        self.assertEqual((decision_deny, rc_deny), ("deny", 82))
        self.assertNotIn("token", json.loads(err_raw))

        decision_ok, rc_ok, _ = self.app.evaluate(
            "push",
            {"remote": "origin", "branch": "main"},
            argv,
            env={"AGENT_MODE": "1", "AGENT_CONFIRM": intent["token"]},
        )
        self.assertEqual((decision_ok, rc_ok), ("proceed", 0))

    def test_cli_flag_outputs_valid_json_contract(self) -> None:
        script = pathlib.Path(__file__).with_name("argstop_typer.py")
        out = subprocess.check_output(
            ["python3", str(script), "--argstop-contract"], text=True
        )
        doc = json.loads(out)
        self.assertEqual(doc["schema_version"], "https://argstop.dev/contract/v1")


if __name__ == "__main__":
    unittest.main()
