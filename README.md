# V.A.L.K.Y.R.I.E. v1.0.0

**Employee Access Audit & Offboarding Automation System (Joiner-Mover-Leaver IAM Governance + JSON-RPC 2.0 MCP Server)**

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero%20(Stdlib%20Only)-3fb950)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![MCP Server](https://img.shields.io/badge/MCP-JSON--RPC%202.0-8957e5)](valkyrie_iam/mcp_server.py)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-Mapped-d73a4a)](#jml-governance--mitre-attck-rules)

[![V.A.L.K.Y.R.I.E. MCP server – quality and maintenance score on Glama](https://glama.ai/mcp/servers/kukrejaagirish/valkyrie-iam-offboarding/badges/card.svg)](https://glama.ai/mcp/servers/kukrejaagirish/valkyrie-iam-offboarding)

**V.A.L.K.Y.R.I.E.** cross-references authoritative HR roster records (`active`, `terminated`, `transferred`) against identity provider accounts (**Microsoft Entra ID**, **Okta**, **AWS IAM**, **GitHub**, **Slack**) and credential inventories (SSH keys, PATs, API tokens, AWS access keys) to detect Joiner-Mover-Leaver (JML) drift, compute an **IAM Hygiene Score (0–100, A+–F, PASS/BLOCKED)**, and generate ready-to-run deprovisioning playbooks.

---

## JML Governance & MITRE ATT&CK Rules

| Rule ID | Severity | MITRE ATT&CK | Category | Detection Logic |
| :--- | :--- | :--- | :--- | :--- |
| **`VALKYRIE-JML-001`** | `CRITICAL` | `T1078.004` (Valid Accounts: Cloud Accounts) | **Leaver / Zombie Account** | Terminated employee (`status == "terminated"`) still has an `enabled` account in Entra ID, Okta, AWS IAM, GitHub, or Slack. |
| **`VALKYRIE-JML-002`** | `HIGH` | `T1098` (Account Manipulation) | **Mover / Privilege Creep** | Transferred employee retains prior department, admin, or production permissions outside their current `allowed_groups`. |
| **`VALKYRIE-JML-003`** | `CRITICAL` | `T1552.004` (Private Keys / Tokens) | **Credential & Token Drift** | Active SSH keys, PATs, API tokens, or AWS access keys belonging to offboarded users or dormant `> 90` days. |
| **`VALKYRIE-JML-004`** | `HIGH` | `T1136.003` (Create Account: Cloud Account) | **Shadow / Unmapped Account** | Enabled account with no matching HR `employee_id` (contractor or service-account drift). |

---

## Live Terminal Output & Verification

### 1. Leaver Breach Risk Audit (`0/100`, Grade `F`, `BLOCKED`)
![Leaver Breach Risk Audit](docs/images/valkyrie-leaver-audit.svg)

### 2. Automated Offboarding Playbook (`Entra ID`, `Okta`, `AWS IAM`, `GitHub`, `Slack`)
![Automated Offboarding Playbook](docs/images/valkyrie-offboarding-playbook.svg)

### 3. Compliant Zero-Trust Tenant Scan (`100/100`, Grade `A+`, `PASS`)
![Compliant Tenant Scan](docs/images/valkyrie-compliant-scan.svg)

### 4. Unit & MCP JSON-RPC 2.0 Test Suite (`6/6 OK`)
![Unit and MCP Tests](docs/images/valkyrie-mcp-tests.svg)

---

## Quickstart

### Installation (Zero External Dependencies)
```bash
git clone https://github.com/kukrejaagirish/valkyrie-iam-offboarding.git
cd valkyrie-iam-offboarding
pip install -e .
```

### CLI Usage
```bash
# Audit a tenant directory (returns exit code 0 on PASS, 1 on BLOCKED)
valkyrie scan samples/leaver_breach_risk
valkyrie scan samples/compliant_tenant

# Generate ready-to-run deprovisioning commands
valkyrie playbook samples/leaver_breach_risk

# JSON output for CI/CD pipelines
valkyrie scan samples/leaver_breach_risk`--json

# Start the JSON-RPC 2.0 stdio MCP server
valkyrie mcp
```

### Run Unit Tests
```bash
python3 -m unittest discover -s tests -v
```

---

## MCP Server Integration (JSON-RPC 2.0)

`valkyrie mcp` exposes a stdio **Model Context Protocol (MCP)** server supporting `initialize`, `tools/list`, and `tools/call` with three tools:

| MCP Tool | Description |
| :--- | :--- |
| `valkyrie_audit_jml_access` | Runs full JML audit on a directory and returns the 0–100 Hygiene Scorecard & findings. |
| `valkyrie_detect_privilege_creep` | Audits specifically for `VALKYRIE-JML-002` (Mover privilege creep / MITRE `T1098`). |
| `valkyrie_generate_offboarding_playbook` | Produces ordered, provider-specific deprovisioning CLI/API commands. |

Example MCP client configuration:
```json
{
  "mcpServers": {
    "valkyrie-iam-offboarding": {
      "command": "valkyrie",
      "args": ["mcp"]
    }
  }
}
```

---

## Author & License

- **Author**: Mr. Girish Ramesh Kukreja, Cybersecurity Researcher
- **GitHub**: [https://github.com/kukrejaagirish](https://github.com/kukrejaagirish)
- **LinkedIn**: [https://www.linkedin.com/in/girish-ramesh-kukreja-a12b37365](https://www.linkedin.com/in/girish-ramesh-kukreja-a12b37365)
- **License**: [MIT](LICENSE)
