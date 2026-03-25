# AWS IAM Security Auditor

**CIS AWS Foundations Benchmark-aligned IAM scanner** that audits your AWS account for identity misconfigurations, over-privileged roles, and policy violations — with terminal, JSON, and HTML report output.

---

## What It Checks

| Check ID | Finding | Severity | CIS Ref |
|----------|---------|----------|---------|
| IAM-001 | Root account has active access keys | CRITICAL | CIS 1.4 |
| IAM-002 | Console user has no MFA device | HIGH | CIS 1.10 |
| IAM-003 | Access key older than 90 days | MEDIUM | CIS 1.14 |
| IAM-004 | User has AdministratorAccess / inline policy | HIGH | CIS 1.16 |
| IAM-005 | Custom policy grants Action:* on Resource:* | HIGH | — |
| IAM-006 | No account password policy configured | HIGH | CIS 1.8 |
| IAM-007 | Weak password policy setting | MEDIUM | CIS 1.8–1.12 |

---

## Quick Start

```bash
git clone https://github.com/YOUR-USERNAME/aws-iam-auditor
cd aws-iam-auditor
pip install -r requirements.txt

# Demo mode — no AWS credentials needed
python main.py --mock

# Scan real AWS account (uses default ~/.aws/credentials)
python main.py

# Named AWS profile
python main.py --profile security-audit

# Generate HTML report
python main.py --mock --html report.html

# Generate JSON report
python main.py --profile prod --output findings.json
```

---

## Sample Output

```
═════════════════════════════════════════════════════════════════
  AWS IAM SECURITY AUDITOR — FINDINGS REPORT
═════════════════════════════════════════════════════════════════
  Scanned  : 2025-03-24 14:00 UTC
  Total    : 5 finding(s)
  🔴 CRITICAL   : 1
  🟠 HIGH        : 2
  🟡 MEDIUM      : 2

🔴 [CRITICAL] IAM-001 — Root account has active access keys
   Resource    : arn:aws:iam::root
   Remediation : Delete all root account access keys immediately.
   CIS Ref     : CIS 1.4
```

The `--html` flag generates a full styled report:

![HTML Report Preview](docs/report_preview.png)

---

## Project Structure

```
aws-iam-auditor/
├── main.py                  # CLI: run audit, print + save report
├── src/
│   └── iam_auditor.py       # All audit checks + Finding data model
├── tests/
│   └── test_auditor.py      # Unit tests with mocked boto3 responses
├── docs/
│   └── report_preview.png   # Screenshot of HTML output
├── requirements.txt
└── README.md
```

---

## AWS Permissions Required

To run against a real account, the auditing IAM role/user needs:

```json
{
  "Effect": "Allow",
  "Action": [
    "iam:GetAccountSummary",
    "iam:GetAccountPasswordPolicy",
    "iam:ListUsers",
    "iam:ListAccessKeys",
    "iam:ListMFADevices",
    "iam:GetLoginProfile",
    "iam:ListAttachedUserPolicies",
    "iam:ListUserPolicies",
    "iam:ListPolicies",
    "iam:GetPolicyVersion"
  ],
  "Resource": "*"
}
```

> **Read-only.** This tool never modifies any AWS resource.

---

## Skills Demonstrated

`Python` · `AWS IAM` · `boto3` · `CIS Benchmarks` · `Cloud Security` · `Security Automation` · `Vulnerability Management` · `HTML Reporting`

---

## Author

**Harshith Shiva** — Cybersecurity Engineer  
[LinkedIn](https://linkedin.com/in/YOUR-LINKEDIN) · [Portfolio](https://YOUR-PORTFOLIO-URL)
