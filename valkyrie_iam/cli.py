"""
V.A.L.K.Y.R.I.E. CLI — Employee Access Audit & Offboarding Automation System.
Commands:
  valkyrie scan <dir>
  valkyrie playbook <dir>
  valkyrie mcp
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from valkyrie_iam import __author__, __version__
from valkyrie_iam.engines.jml_auditor import JMLAccessAuditor
from valkyrie_iam.engines.offboarding_playbook import OffboardingPlaybookEngine
from valkyrie_iam.mcp_server import ValkyrieMCPServer


def _render_scan(scorecard_dict: dict) -> str:
    lines: list[str] = []
    gate = scorecard_dict["gate"]
    gate_tag = "[PASS]" if gate == "PASS" else "[BLOCKED]"
    lines.append(
        f"V.A.L.K.Y.R.I.E. v{__version__} — JML IAM Access Audit"
    )
    lines.append("=" * 68)
    lines.append(f"Tenant          : {scorecard_dict['tenant_name']}")
    lines.append(f"Scanned At      : {scorecard_dict['scanned_at']}")
    lines.append(
        f"Inventory       : {scorecard_dict['total_hr_records']} HR records | "
        f"{scorecard_dict['total_accounts']} IdP accounts | "
        f"{scorecard_dict['total_tokens']} tokens/keys"
    )
    lines.append(
        f"Hygiene Score   : {scorecard_dict['score']}/100  "
        f"(Grade: {scorecard_dict['grade']})  Gate: {gate_tag}"
    )
    lines.append(
        f"Findings        : {scorecard_dict['findings_count']} total "
        f"({scorecard_dict['critical_count']} CRITICAL, {scorecard_dict['high_count']} HIGH)"
    )
    lines.append("-" * 68)

    if not scorecard_dict["findings"]:
        lines.append("No JML violations detected. All identity states are compliant.")
    else:
        for idx, f in enumerate(scorecard_dict["findings"], start=1):
            lines.append(
                f"[{idx:02d}] {f['rule_id']} | {f['severity']} | MITRE {f['mitre_attack']} | {f['provider']}"
            )
            lines.append(f"     Target : {f['target_username']} ({f['target_id']})")
            lines.append(f"     Issue  : {f['description']}")
            lines.append(f"     Action : {f['remediation_summary']}")
    lines.append("=" * 68)
    return "\n".join(lines)


def _render_playbook(scorecard_dict: dict, steps: list[dict]) -> str:
    lines: list[str] = []
    lines.append(
        f"V.A.L.K.Y.R.I.E. v{__version__} — Automated Offboarding Playbook"
    )
    lines.append("=" * 68)
    lines.append(
        f"Tenant: {scorecard_dict['tenant_name']} | Score: {scorecard_dict['score']}/100 "
        f"| Grade: {scorecard_dict['grade']} | Gate: {scorecard_dict['gate']}"
    )
    lines.append("-" * 68)
    if not steps:
        lines.append("No deprovisioning actions required. Tenant is clean.")
    else:
        for step in steps:
            lines.append(
                f"Step {step['step_number']:02d} [{step['severity']}] {step['rule_id']} ({step['provider']}) -> {step['target']}"
            )
            lines.append(f"  $ {step['command']}")
    lines.append("=" * 68)
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="valkyrie",
        description=(
            f"V.A.L.K.Y.R.I.E. v{__version__} — Employee Access Audit & Offboarding "
            f"Automation System by {__author__}"
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_p = subparsers.add_parser("scan", help="Audit JML IAM state for a tenant directory")
    scan_p.add_argument("directory", help="Path to tenant directory")
    scan_p.add_argument("--json", action="store_true", help="Output JSON instead of text")

    pb_p = subparsers.add_parser("playbook", help="Generate deprovisioning playbook commands")
    pb_p.add_argument("directory", help="Path to tenant directory")
    pb_p.add_argument("--json", action="store_true", help="Output JSON instead of text")

    subparsers.add_parser("mcp", help="Start JSON-RPC 2.0 MCP server on stdio")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "mcp":
        ValkyrieMCPServer().run_stdio()
        return 0

    auditor = JMLAccessAuditor()
    playbook_engine = OffboardingPlaybookEngine()
    ctx = auditor.audit_directory(args.directory)
    scorecard = playbook_engine.build_scorecard(
        tenant_name=ctx["tenant_name"],
        total_hr_records=len(ctx["hr_records"]),
        total_accounts=len(ctx["accounts"]),
        total_tokens=len(ctx["tokens"]),
        findings=ctx["findings"],
    )
    scorecard_dict = scorecard.to_dict()

    if args.command == "scan":
        if args.json:
            print(json.dumps(scorecard_dict, indent=2))
        else:
            print(_render_scan(scorecard_dict))
        return 0 if scorecard.gate == "PASS" else 1

    if args.command == "playbook":
        steps = [s.to_dict() for s in playbook_engine.generate_playbook(ctx["findings"])]
        if args.json:
            print(json.dumps({"scorecard": scorecard_dict, "playbook": steps}, indent=2))
        else:
            print(_render_playbook(scorecard_dict, steps))
        return 0 if scorecard.gate == "PASS" else 1

    return 2


if __name__ == "__main__":
    sys.exit(main())
