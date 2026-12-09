"""
JMLAccessAuditor — Joiner-Mover-Leaver (JML) IAM Governance Audit Engine.
Detects zombie leaver accounts, mover privilege creep, unrevoked tokens,
and shadow/unmapped accounts across Entra ID, Okta, AWS IAM, GitHub, and Slack.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from valkyrie_iam.models import (
    CredentialToken,
    Finding,
    HRRecord,
    IdentityAccount,
)

DORMANT_THRESHOLD_DAYS = 90


class JMLAccessAuditor:
    """Audits HR roster data against identity provider accounts and credentials."""

    def __init__(self, dormant_days: int = DORMANT_THRESHOLD_DAYS) -> None:
        self.dormant_days = dormant_days

    @staticmethod
    def load_directory(
        target_dir: str | Path,
    ) -> tuple[str, list[HRRecord], list[IdentityAccount], list[CredentialToken]]:
        """Load hr_roster.json and identity_inventory.json from a directory."""
        base = Path(target_dir)
        if not base.is_dir():
            raise FileNotFoundError(f"Target directory not found: {base}")

        hr_path = base / "hr_roster.json"
        inv_path = base / "identity_inventory.json"
        if not hr_path.is_file():
            raise FileNotFoundError(f"Missing HR roster file: {hr_path}")
        if not inv_path.is_file():
            raise FileNotFoundError(f"Missing identity inventory file: {inv_path}")

        hr_raw = json.loads(hr_path.read_text(encoding="utf-8"))
        inv_raw = json.loads(inv_path.read_text(encoding="utf-8"))

        hr_list = hr_raw.get("employees", hr_raw) if isinstance(hr_raw, dict) else hr_raw
        tenant_name = (
            inv_raw.get("tenant_name")
            or (hr_raw.get("tenant_name") if isinstance(hr_raw, dict) else None)
            or base.name
        )
        accounts_raw = inv_raw.get("accounts", [])
        tokens_raw = inv_raw.get("tokens", [])

        hr_records = [HRRecord.from_dict(item) for item in hr_list]
        accounts = [IdentityAccount.from_dict(item) for item in accounts_raw]
        tokens = [CredentialToken.from_dict(item) for item in tokens_raw]
        return str(tenant_name), hr_records, accounts, tokens

    def audit(
        self,
        hr_records: list[HRRecord],
        accounts: list[IdentityAccount],
        tokens: list[CredentialToken],
        only_rules: set[str] | None = None,
    ) -> list[Finding]:
        """Run all JML audit rules and return structured findings."""
        hr_by_id: dict[str, HRRecord] = {rec.employee_id: rec for rec in hr_records}
        hr_by_email: dict[str, HRRecord] = {
            rec.email.lower(): rec for rec in hr_records if rec.email
        }

        findings: list[Finding] = []

        def _enabled(rule_id: str) -> bool:
            return only_rules is None or rule_id in only_rules

        # 1. Account-level checks: JML-001, JML-002, JML-004
        for acct in accounts:
            hr = self._resolve_hr(acct.employee_id, acct.email, hr_by_id, hr_by_email)

            # VALKYRIE-JML-004: Shadow / unmapped accounts with no matching HR employee ID
            if _enabled("VALKYRIE-JML-004"):
                if acct.enabled and (not acct.employee_id or acct.employee_id not in hr_by_id):
                    findings.append(
                        Finding(
                            rule_id="VALKYRIE-JML-004",
                            title="Shadow / Unmapped Account Without Authoritative HR Record",
                            severity="HIGH",
                            mitre_attack="T1136.003",
                            provider=acct.provider,
                            target_id=acct.account_id,
                            target_username=acct.username,
                            employee_id=acct.employee_id,
                            description=(
                                f"Active {acct.provider} account '{acct.username}' ({acct.account_id}) "
                                f"has no matching HR employee_id (employee_id={acct.employee_id!r}), "
                                f"indicating contractor or service-account drift."
                            ),
                            remediation_summary=(
                                f"Verify ownership of '{acct.username}' or disable/remove the unmapped "
                                f"{acct.provider} account immediately."
                            ),
                            evidence={
                                "provider": acct.provider,
                                "account_id": acct.account_id,
                                "username": acct.username,
                                "is_service_account": acct.is_service_account,
                                "groups": acct.groups,
                                "privileges": acct.privileges,
                                "org": acct.org,
                            },
                        )
                    )
                    continue

            if hr is None:
                continue

            # VALKYRIE-JML-001: Zombie / orphaned active accounts for terminated employees
            if _enabled("VALKYRIE-JML-001"):
                if hr.status == "terminated" and acct.enabled:
                    findings.append(
                        Finding(
                            rule_id="VALKYRIE-JML-001",
                            title="Zombie Active Account for Terminated Employee",
                            severity="CRITICAL",
                            mitre_attack="T1078.004",
                            provider=acct.provider,
                            target_id=acct.account_id,
                            target_username=acct.username,
                            employee_id=hr.employee_id,
                            description=(
                                f"Terminated employee {hr.full_name} ({hr.employee_id}, terminated "
                                f"{hr.termination_date or 'N/A'}) still has an enabled {acct.provider} "
                                f"account '{acct.username}'."
                            ),
                            remediation_summary=(
                                f"Revoke active sessions and disable/delete {acct.provider} account "
                                f"'{acct.username}'."
                            ),
                            evidence={
                                "provider": acct.provider,
                                "account_id": acct.account_id,
                                "username": acct.username,
                                "employee_id": hr.employee_id,
                                "termination_date": hr.termination_date,
                                "last_login_days_ago": acct.last_login_days_ago,
                                "org": acct.org,
                            },
                        )
                    )

            # VALKYRIE-JML-002: Privilege creep after department transfer
            if _enabled("VALKYRIE-JML-002"):
                if acct.enabled and (hr.status == "transferred" or hr.previous_department):
                    allowed = set(hr.allowed_groups)
                    excess_groups = [g for g in acct.groups if g not in allowed]
                    excess_privs = [p for p in acct.privileges if p not in allowed]
                    if excess_groups or excess_privs:
                        findings.append(
                            Finding(
                                rule_id="VALKYRIE-JML-002",
                                title="Privilege Creep After Department / Role Transfer",
                                severity="HIGH",
                                mitre_attack="T1098",
                                provider=acct.provider,
                                target_id=acct.account_id,
                                target_username=acct.username,
                                employee_id=hr.employee_id,
                                description=(
                                    f"Transferred employee {hr.full_name} ({hr.employee_id}) moved from "
                                    f"{hr.previous_department or 'prior dept'} -> {hr.department} ({hr.role}) "
                                    f"but retains unrevoked {acct.provider} access: "
                                    f"groups={excess_groups}, privileges={excess_privs}."
                                ),
                                remediation_summary=(
                                    f"Strip legacy groups/privileges ({excess_groups + excess_privs}) "
                                    f"from '{acct.username}' in {acct.provider}."
                                ),
                                evidence={
                                    "provider": acct.provider,
                                    "account_id": acct.account_id,
                                    "username": acct.username,
                                    "employee_id": hr.employee_id,
                                    "previous_department": hr.previous_department,
                                    "current_department": hr.department,
                                    "excess_groups": excess_groups,
                                    "excess_privileges": excess_privs,
                                    "org": acct.org,
                                },
                            )
                        )

        # 2. Credential / Token checks: VALKYRIE-JML-003
        if _enabled("VALKYRIE-JML-003"):
            for token in tokens:
                if token.status != "active":
                    continue
                hr = hr_by_id.get(token.employee_id) if token.employee_id else None
                is_terminated = hr is not None and hr.status == "terminated"
                dormant_days = (
                    token.last_used_days_ago
                    if token.last_used_days_ago is not None
                    else token.age_days
                )
                is_dormant = dormant_days > self.dormant_days

                if is_terminated or is_dormant:
                    reason = (
                        f"belongs to terminated employee {hr.full_name} ({hr.employee_id})"
                        if is_terminated and hr is not None
                        else f"has been dormant for {dormant_days} days (> {self.dormant_days}d threshold)"
                    )
                    findings.append(
                        Finding(
                            rule_id="VALKYRIE-JML-003",
                            title="Unrevoked Credential / Token (Offboarded or Dormant > 90d)",
                            severity="CRITICAL",
                            mitre_attack="T1552.004",
                            provider=token.provider,
                            target_id=token.token_id,
                            target_username=token.owner_username,
                            employee_id=token.employee_id,
                            description=(
                                f"Active {token.provider} {token.token_type} '{token.token_id}' "
                                f"owned by '{token.owner_username}' {reason}."
                            ),
                            remediation_summary=(
                                f"Immediately revoke {token.token_type} '{token.token_id}' in "
                                f"{token.provider}."
                            ),
                            evidence={
                                "provider": token.provider,
                                "token_id": token.token_id,
                                "token_type": token.token_type,
                                "owner_username": token.owner_username,
                                "employee_id": token.employee_id,
                                "is_terminated": is_terminated,
                                "dormant_days": dormant_days,
                                "scopes": token.scopes,
                                "org": token.org,
                            },
                        )
                    )

        return findings

    def audit_directory(
        self, target_dir: str | Path, only_rules: set[str] | None = None
    ) -> dict[str, Any]:
        """Convenience method to load a directory and return raw audit context."""
        tenant_name, hr_records, accounts, tokens = self.load_directory(target_dir)
        findings = self.audit(hr_records, accounts, tokens, only_rules=only_rules)
        return {
            "tenant_name": tenant_name,
            "hr_records": hr_records,
            "accounts": accounts,
            "tokens": tokens,
            "findings": findings,
        }

    @staticmethod
    def _resolve_hr(
        employee_id: str | None,
        email: str | None,
        hr_by_id: dict[str, HRRecord],
        hr_by_email: dict[str, HRRecord],
    ) -> HRRecord | None:
        if employee_id and employee_id in hr_by_id:
            return hr_by_id[employee_id]
        if email and email.lower() in hr_by_email and not employee_id:
            return None
        return None
