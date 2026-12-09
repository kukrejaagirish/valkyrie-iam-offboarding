"""Data models for V.A.L.K.Y.R.I.E. JML IAM governance and offboarding."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


SUPPORTED_PROVIDERS = ("entra_id", "okta", "aws_iam", "github", "slack")


@dataclass
class HRRecord:
    """Authoritative HR roster record for an employee."""

    employee_id: str
    full_name: str
    email: str
    department: str
    role: str
    status: str  # "active" | "terminated" | "transferred"
    termination_date: str | None = None
    previous_department: str | None = None
    previous_role: str | None = None
    allowed_groups: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "HRRecord":
        return cls(
            employee_id=str(data["employee_id"]),
            full_name=str(data["full_name"]),
            email=str(data["email"]),
            department=str(data["department"]),
            role=str(data["role"]),
            status=str(data["status"]).lower(),
            termination_date=data.get("termination_date"),
            previous_department=data.get("previous_department"),
            previous_role=data.get("previous_role"),
            allowed_groups=list(data.get("allowed_groups", [])),
        )


@dataclass
class IdentityAccount:
    """Identity provider account across Entra ID, Okta, AWS IAM, GitHub, or Slack."""

    account_id: str
    provider: str  # "entra_id" | "okta" | "aws_iam" | "github" | "slack"
    username: str
    email: str | None = None
    employee_id: str | None = None
    enabled: bool = True
    groups: list[str] = field(default_factory=list)
    privileges: list[str] = field(default_factory=list)
    last_login_days_ago: int | None = None
    is_service_account: bool = False
    org: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "IdentityAccount":
        return cls(
            account_id=str(data["account_id"]),
            provider=str(data["provider"]).lower(),
            username=str(data["username"]),
            email=data.get("email"),
            employee_id=data.get("employee_id"),
            enabled=bool(data.get("enabled", True)),
            groups=list(data.get("groups", [])),
            privileges=list(data.get("privileges", [])),
            last_login_days_ago=data.get("last_login_days_ago"),
            is_service_account=bool(data.get("is_service_account", False)),
            org=data.get("org"),
        )


@dataclass
class CredentialToken:
    """SSH key, PAT, API token, or AWS access key."""

    token_id: str
    provider: str
    token_type: str  # "pat" | "ssh_key" | "api_token" | "access_key"
    owner_username: str
    employee_id: str | None = None
    status: str = "active"  # "active" | "revoked"
    age_days: int = 0
    last_used_days_ago: int | None = None
    scopes: list[str] = field(default_factory=list)
    org: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CredentialToken":
        return cls(
            token_id=str(data["token_id"]),
            provider=str(data["provider"]).lower(),
            token_type=str(data["token_type"]).lower(),
            owner_username=str(data["owner_username"]),
            employee_id=data.get("employee_id"),
            status=str(data.get("status", "active")).lower(),
            age_days=int(data.get("age_days", 0)),
            last_used_days_ago=data.get("last_used_days_ago"),
            scopes=list(data.get("scopes", [])),
            org=data.get("org"),
        )


@dataclass
class Finding:
    """Security/governance finding produced by JMLAccessAuditor."""

    rule_id: str
    title: str
    severity: str  # "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"
    mitre_attack: str
    provider: str
    target_id: str
    target_username: str
    employee_id: str | None
    description: str
    remediation_summary: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RemediationStep:
    """Concrete, ready-to-run deprovisioning command for a finding."""

    step_number: int
    rule_id: str
    severity: str
    provider: str
    target: str
    command: str
    description: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AuditScorecard:
    """Overall IAM hygiene scorecard and release/compliance gate."""

    tenant_name: str
    scanned_at: str
    total_hr_records: int
    total_accounts: int
    total_tokens: int
    score: int
    grade: str
    gate: str  # "PASS" | "BLOCKED"
    findings_count: int
    critical_count: int
    high_count: int
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["findings"] = [f.to_dict() for f in self.findings]
        return data
