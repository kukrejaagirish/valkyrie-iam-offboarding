"""
OffboardingPlaybookEngine — Computes 0-100 IAM Hygiene Score, A+ to F grade,
PASS/BLOCKED gate, and generates ready-to-run deprovisioning commands across
Entra ID, Okta, AWS IAM, GitHub, and Slack.
"""

from __future__ import annotations

from datetime import datetime, timezone

from valkyrie_iam.models import AuditScorecard, Finding, RemediationStep


SEVERITY_PENALTY = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
}


class OffboardingPlaybookEngine:
    """Scores JML audit findings and builds an executable offboarding playbook."""

    @staticmethod
    def compute_score(findings: list[Finding]) -> tuple[int, str, str]:
        """Return (score, grade, gate) from a list of findings."""
        penalty = sum(SEVERITY_PENALTY.get(f.severity, 5) for f in findings)
        score = max(0, min(100, 100 - penalty))

        if score >= 95:
            grade = "A+"
        elif score >= 90:
            grade = "A"
        elif score >= 80:
            grade = "B"
        elif score >= 70:
            grade = "C"
        elif score >= 60:
            grade = "D"
        else:
            grade = "F"

        critical_count = sum(1 for f in findings if f.severity == "CRITICAL")
        gate = "PASS" if (critical_count == 0 and score >= 80) else "BLOCKED"
        return score, grade, gate

    def build_scorecard(
        self,
        tenant_name: str,
        total_hr_records: int,
        total_accounts: int,
        total_tokens: int,
        findings: list[Finding],
        scanned_at: str | None = None,
    ) -> AuditScorecard:
        """Build a complete AuditScorecard."""
        score, grade, gate = self.compute_score(findings)
        critical_count = sum(1 for f in findings if f.severity == "CRITICAL")
        high_count = sum(1 for f in findings if f.severity == "HIGH")
        ts = scanned_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        return AuditScorecard(
            tenant_name=tenant_name,
            scanned_at=ts,
            total_hr_records=total_hr_records,
            total_accounts=total_accounts,
            total_tokens=total_tokens,
            score=score,
            grade=grade,
            gate=gate,
            findings_count=len(findings),
            critical_count=critical_count,
            high_count=high_count,
            findings=findings,
        )

    def generate_playbook(self, findings: list[Finding]) -> list[RemediationStep]:
        """Generate ordered, ready-to-run deprovisioning commands for each finding."""
        severity_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        ordered = sorted(findings, key=lambda f: (severity_rank.get(f.severity, 9), f.rule_id))

        steps: list[RemediationStep] = []
        for idx, finding in enumerate(ordered, start=1):
            cmd = self._command_for_finding(finding)
            steps.append(
                RemediationStep(
                    step_number=idx,
                    rule_id=finding.rule_id,
                    severity=finding.severity,
                    provider=finding.provider,
                    target=f"{finding.target_username} ({finding.target_id})",
                    command=cmd,
                    description=finding.remediation_summary,
                )
            )
        return steps

    @staticmethod
    def _command_for_finding(finding: Finding) -> str:
        ev = finding.evidence
        provider = finding.provider
        user = finding.target_username
        target_id = finding.target_id
        org = ev.get("org") or "acme-corp"

        if finding.rule_id == "VALKYRIE-JML-003":
            token_type = ev.get("token_type", "api_token")
            if provider == "aws_iam":
                return (
                    f"aws iam delete-access-key --user-name {user} "
                    f"--access-key-id {target_id}"
                )
            if provider == "github":
                if token_type == "ssh_key":
                    return f"gh api -X DELETE /users/{user}/keys/{target_id}"
                return (
                    f"gh api -X DELETE /orgs/{org}/personal-access-tokens/{target_id}"
                )
            if provider == "okta":
                return f"okta-cli tokens revoke --id {target_id} --user {user}"
            if provider == "entra_id":
                return f"Revoke-MgUserSignInSession -UserId '{user}' && Remove-MgUserAuthenticationMethod -UserId '{user}' -AuthenticationMethodId '{target_id}'"
            if provider == "slack":
                return (
                    f"curl -X POST https://slack.com/api/auth.revoke "
                    f"-H 'Authorization: Bearer $SLACK_ADMIN_TOKEN' -d 'token_id={target_id}'"
                )

        if finding.rule_id == "VALKYRIE-JML-002":
            excess = ev.get("excess_groups", []) + ev.get("excess_privileges", [])
            excess_str = ",".join(excess) if excess else "legacy-privileges"
            if provider == "aws_iam":
                return (
                    f"aws iam detach-user-policy --user-name {user} "
                    f"--policy-arn arn:aws:iam::aws:policy/{excess[0] if excess else 'AdministratorAccess'}"
                )
            if provider == "entra_id":
                return (
                    f"Remove-MgGroupMemberByRef -GroupId '{excess[0] if excess else 'legacy-group-id'}' "
                    f"-DirectoryObjectId '{target_id}'"
                )
            if provider == "okta":
                return f"okta-cli users remove-from-group --id {target_id} --groups '{excess_str}'"
            if provider == "github":
                return f"gh api -X DELETE /orgs/{org}/teams/{excess[0] if excess else 'platform-admins'}/memberships/{user}"
            if provider == "slack":
                return (
                    f"curl -X PATCH https://api.slack.com/scim/v1/Users/{target_id} "
                    f"-H 'Authorization: Bearer $SLACK_SCIM_TOKEN' -d '{{\"groups\":[]}}'"
                )

        if provider == "entra_id":
            if finding.rule_id == "VALKYRIE-JML-001":
                return (
                    f"Revoke-MgUserSignInSession -UserId '{user}'; "
                    f"Remove-MgUser -UserId '{user}'"
                )
            return (
                f"Revoke-MgUserSignInSession -UserId '{user}'; "
                f"Update-MgUser -UserId '{user}' -AccountEnabled:$false"
            )
        if provider == "okta":
            return f"okta-cli users deactivate --id {target_id} --login {user}"
        if provider == "aws_iam":
            return (
                f"aws iam delete-login-profile --user-name {user} && "
                f"aws iam delete-user --user-name {user}"
            )
        if provider == "github":
            return f"gh api -X DELETE /orgs/{org}/members/{user}"
        if provider == "slack":
            return (
                f"curl -X DELETE https://api.slack.com/scim/v1/Users/{target_id} "
                f"-H 'Authorization: Bearer $SLACK_SCIM_TOKEN'"
            )

        return f"# Manual deprovisioning required for {provider}:{user} ({target_id})"
