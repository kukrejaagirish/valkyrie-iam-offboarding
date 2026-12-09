"""Unit tests for V.A.L.K.Y.R.I.E. JML IAM governance & MCP server."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from valkyrie_iam.engines.jml_auditor import JMLAccessAuditor
from valkyrie_iam.engines.offboarding_playbook import OffboardingPlaybookEngine
from valkyrie_iam.mcp_server import ValkyrieMCPServer
from valkyrie_iam.models import CredentialToken, HRRecord, IdentityAccount

REPO_ROOT = Path(__file__).resolve().parent.parent
BREACH_DIR = REPO_ROOT / "samples" / "leaver_breach_risk"
COMPLIANT_DIR = REPO_ROOT / "samples" / "compliant_tenant"


class TestValkyrieJMLAuditor(unittest.TestCase):
    def setUp(self) -> None:
        self.auditor = JMLAccessAuditor()
        self.playbook = OffboardingPlaybookEngine()

    def test_jml_001_zombie_terminated_account(self) -> None:
        hr = [
            HRRecord(
                employee_id="EMP-1",
                full_name="Alice Terminated",
                email="alice@corp.io",
                department="Eng",
                role="SRE",
                status="terminated",
                termination_date="2026-10-01",
            )
        ]
        accts = [
            IdentityAccount(
                account_id="entra-1",
                provider="entra_id",
                username="alice@corp.io",
                email="alice@corp.io",
                employee_id="EMP-1",
                enabled=True,
            )
        ]
        findings = self.auditor.audit(hr, accts, [])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "VALKYRIE-JML-001")
        self.assertEqual(findings[0].severity, "CRITICAL")
        self.assertEqual(findings[0].mitre_attack, "T1078.004")

    def test_jml_002_privilege_creep_after_transfer(self) -> None:
        hr = [
            HRRecord(
                employee_id="EMP-2",
                full_name="Bob Mover",
                email="bob@corp.io",
                department="Marketing",
                role="Marketer",
                status="transferred",
                previous_department="Platform",
                allowed_groups=["marketing-users"],
            )
        ]
        accts = [
            IdentityAccount(
                account_id="aws-2",
                provider="aws_iam",
                username="bob.mover",
                email="bob@corp.io",
                employee_id="EMP-2",
                enabled=True,
                groups=["marketing-users"],
                privileges=["AdministratorAccess"],
            )
        ]
        findings = self.auditor.audit(hr, accts, [])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "VALKYRIE-JML-002")
        self.assertEqual(findings[0].severity, "HIGH")
        self.assertEqual(findings[0].mitre_attack, "T1098")

    def test_jml_003_unrevoked_offboarded_and_dormant_tokens(self) -> None:
        hr = [
            HRRecord(
                employee_id="EMP-3",
                full_name="Carol Leaver",
                email="carol@corp.io",
                department="Eng",
                role="Dev",
                status="terminated",
            ),
            HRRecord(
                employee_id="EMP-4",
                full_name="Dave Active",
                email="dave@corp.io",
                department="Eng",
                role="Dev",
                status="active",
            ),
        ]
        tokens = [
            CredentialToken(
                token_id="ghp_leaver",
                provider="github",
                token_type="pat",
                owner_username="carol-dev",
                employee_id="EMP-3",
                status="active",
                age_days=40,
                last_used_days_ago=3,
            ),
            CredentialToken(
                token_id="AKIA_DORMANT",
                provider="aws_iam",
                token_type="access_key",
                owner_username="dave.active",
                employee_id="EMP-4",
                status="active",
                age_days=150,
                last_used_days_ago=120,
            ),
        ]
        findings = self.auditor.audit(hr, [], tokens)
        self.assertEqual(len(findings), 2)
        for f in findings:
            self.assertEqual(f.rule_id, "VALKYRIE-JML-003")
            self.assertEqual(f.severity, "CRITICAL")
            self.assertEqual(f.mitre_attack, "T1552.004")

    def test_jml_004_shadow_unmapped_account(self) -> None:
        hr = [
            HRRecord(
                employee_id="EMP-5",
                full_name="Eve Active",
                email="eve@corp.io",
                department="Eng",
                role="Dev",
                status="active",
            )
        ]
        accts = [
            IdentityAccount(
                account_id="svc-99",
                provider="aws_iam",
                username="svc-shadow-ci",
                employee_id=None,
                enabled=True,
                is_service_account=True,
            )
        ]
        findings = self.auditor.audit(hr, accts, [])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "VALKYRIE-JML-004")
        self.assertEqual(findings[0].severity, "HIGH")
        self.assertEqual(findings[0].mitre_attack, "T1136.003")

    def test_samples_breach_risk_and_compliant_tenant(self) -> None:
        breach_ctx = self.auditor.audit_directory(BREACH_DIR)
        breach_card = self.playbook.build_scorecard(
            breach_ctx["tenant_name"],
            len(breach_ctx["hr_records"]),
            len(breach_ctx["accounts"]),
            len(breach_ctx["tokens"]),
            breach_ctx["findings"],
        )
        self.assertEqual(breach_card.score, 0)
        self.assertEqual(breach_card.grade, "F")
        self.assertEqual(breach_card.gate, "BLOCKED")
        steps = self.playbook.generate_playbook(breach_ctx["findings"])
        self.assertEqual(len(steps), len(breach_ctx["findings"]))
        commands_joined = "\n".join(s.command for s in steps)
        self.assertIn("Revoke-MgUserSignInSession", commands_joined)
        self.assertIn("okta-cli", commands_joined)
        self.assertIn("aws iam", commands_joined)
        self.assertIn("gh api", commands_joined)
        self.assertIn("scim/v1/Users", commands_joined)

        clean_ctx = self.auditor.audit_directory(COMPLIANT_DIR)
        clean_card = self.playbook.build_scorecard(
            clean_ctx["tenant_name"],
            len(clean_ctx["hr_records"]),
            len(clean_ctx["accounts"]),
            len(clean_ctx["tokens"]),
            clean_ctx["findings"],
        )
        self.assertEqual(clean_card.score, 100)
        self.assertEqual(clean_card.grade, "A+")
        self.assertEqual(clean_card.gate, "PASS")
        self.assertEqual(clean_card.findings_count, 0)

    def test_mcp_json_rpc_initialize_list_and_call(self) -> None:
        server = ValkyrieMCPServer()

        init_resp = server.handle_request(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
        )
        self.assertIsNotNone(init_resp)
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "valkyrie-iam-offboarding")

        list_resp = server.handle_request(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
        )
        tool_names = [t["name"] for t in list_resp["result"]["tools"]]
        self.assertEqual(
            tool_names,
            [
                "valkyrie_audit_jml_access",
                "valkyrie_detect_privilege_creep",
                "valkyrie_generate_offboarding_playbook",
            ],
        )

        call_audit = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "valkyrie_audit_jml_access",
                    "arguments": {"directory": str(BREACH_DIR)},
                },
            }
        )
        audit_data = json.loads(call_audit["result"]["content"][0]["text"])
        self.assertEqual(audit_data["score"], 0)
        self.assertEqual(audit_data["gate"], "BLOCKED")

        call_creep = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "valkyrie_detect_privilege_creep",
                    "arguments": {"directory": str(BREACH_DIR)},
                },
            }
        )
        creep_data = json.loads(call_creep["result"]["content"][0]["text"])
        self.assertEqual(creep_data["rule_id"], "VALKYRIE-JML-002")
        self.assertEqual(creep_data["privilege_creep_count"], 2)

        call_pb = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "valkyrie_generate_offboarding_playbook",
                    "arguments": {"directory": str(BREACH_DIR)},
                },
            }
        )
        pb_data = json.loads(call_pb["result"]["content"][0]["text"])
        self.assertGreaterEqual(pb_data["total_steps"], 6)


if __name__ == "__main__":
    unittest.main()
