"""
ValkyrieMCPServer — JSON-RPC 2.0 stdio Model Context Protocol (MCP) Server.
Exposes JML access auditing, privilege creep detection, and offboarding playbook
generation to AI agents and security orchestrators.
"""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from valkyrie_iam import __version__
from valkyrie_iam.engines.jml_auditor import JMLAccessAuditor
from valkyrie_iam.engines.offboarding_playbook import OffboardingPlaybookEngine


class ValkyrieMCPServer:
    """Zero-dependency JSON-RPC 2.0 MCP server for V.A.L.K.Y.R.I.E."""

    PROTOCOL_VERSION = "2024-11-05"

    def __init__(self) -> None:
        self.auditor = JMLAccessAuditor()
        self.playbook_engine = OffboardingPlaybookEngine()

    @staticmethod
    def list_tools() -> list[dict[str, Any]]:
        """Return MCP tool definitions."""
        return [
            {
                "name": "valkyrie_audit_jml_access",
                "description": (
                    "Audit Joiner-Mover-Leaver (JML) IAM governance across Entra ID, Okta, "
                    "AWS IAM, GitHub, and Slack. Returns 0-100 Hygiene Score, A+-F grade, "
                    "PASS/BLOCKED gate, and MITRE ATT&CK mapped findings."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "directory": {
                            "type": "string",
                            "description": "Path to directory containing hr_roster.json and identity_inventory.json",
                        }
                    },
                    "required": ["directory"],
                },
            },
            {
                "name": "valkyrie_detect_privilege_creep",
                "description": (
                    "Detect Mover privilege creep (VALKYRIE-JML-002 / MITRE T1098) where "
                    "transferred employees retain prior department, admin, or production permissions."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "directory": {
                            "type": "string",
                            "description": "Path to directory containing hr_roster.json and identity_inventory.json",
                        }
                    },
                    "required": ["directory"],
                },
            },
            {
                "name": "valkyrie_generate_offboarding_playbook",
                "description": (
                    "Generate an ordered, ready-to-run deprovisioning playbook with CLI/API "
                    "commands for Entra ID, Okta, AWS IAM, GitHub, and Slack."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "directory": {
                            "type": "string",
                            "description": "Path to directory containing hr_roster.json and identity_inventory.json",
                        }
                    },
                    "required": ["directory"],
                },
            },
        ]

    def handle_request(self, request: dict[str, Any]) -> dict[str, Any] | None:
        """Process a single JSON-RPC 2.0 request and return a response dict (or None for notifications)."""
        req_id = request.get("id")
        method = request.get("method", "")
        params = request.get("params") or {}

        if method == "notifications/initialized":
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": self.PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {
                        "name": "valkyrie-iam-offboarding",
                        "version": __version__,
                    },
                },
            }

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": self.list_tools()},
            }

        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments") or {}
            try:
                payload = self._call_tool(tool_name, arguments)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {"type": "text", "text": json.dumps(payload, indent=2)}
                        ],
                        "isError": False,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32602,
                        "message": str(exc),
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": -32601,
                "message": f"Method not found: {method}",
            },
        }

    def _call_tool(self, tool_name: str | None, arguments: dict[str, Any]) -> dict[str, Any]:
        directory = arguments.get("directory")
        if not directory:
            raise ValueError("Missing required argument: 'directory'")

        if tool_name == "valkyrie_audit_jml_access":
            ctx = self.auditor.audit_directory(directory)
            scorecard = self.playbook_engine.build_scorecard(
                tenant_name=ctx["tenant_name"],
                total_hr_records=len(ctx["hr_records"]),
                total_accounts=len(ctx["accounts"]),
                total_tokens=len(ctx["tokens"]),
                findings=ctx["findings"],
            )
            return scorecard.to_dict()

        if tool_name == "valkyrie_detect_privilege_creep":
            ctx = self.auditor.audit_directory(
                directory, only_rules={"VALKYRIE-JML-002"}
            )
            return {
                "tenant_name": ctx["tenant_name"],
                "rule_id": "VALKYRIE-JML-002",
                "mitre_attack": "T1098",
                "privilege_creep_count": len(ctx["findings"]),
                "findings": [f.to_dict() for f in ctx["findings"]],
            }

        if tool_name == "valkyrie_generate_offboarding_playbook":
            ctx = self.auditor.audit_directory(directory)
            scorecard = self.playbook_engine.build_scorecard(
                tenant_name=ctx["tenant_name"],
                total_hr_records=len(ctx["hr_records"]),
                total_accounts=len(ctx["accounts"]),
                total_tokens=len(ctx["tokens"]),
                findings=ctx["findings"],
            )
            steps = self.playbook_engine.generate_playbook(ctx["findings"])
            return {
                "tenant_name": scorecard.tenant_name,
                "score": scorecard.score,
                "grade": scorecard.grade,
                "gate": scorecard.gate,
                "total_steps": len(steps),
                "playbook": [s.to_dict() for s in steps],
            }

        raise ValueError(f"Unknown tool: {tool_name}")

    def run_stdio(
        self,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
    ) -> None:
        """Run the JSON-RPC 2.0 server loop over stdio."""
        in_stream = stdin or sys.stdin
        out_stream = stdout or sys.stdout

        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                request = json.loads(line)
            except json.JSONDecodeError as exc:
                err_resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
                out_stream.write(json.dumps(err_resp) + "\n")
                out_stream.flush()
                continue

            response = self.handle_request(request)
            if response is not None:
                out_stream.write(json.dumps(response) + "\n")
                out_stream.flush()
