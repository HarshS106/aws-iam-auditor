"""
main.py
-------
CLI for the AWS IAM Auditor.

Usage:
    # Scan using default AWS credentials / environment variables
    python main.py

    # Scan using a named AWS profile
    python main.py --profile my-audit-profile

    # Save JSON report
    python main.py --output iam_report.json

    # Generate HTML report
    python main.py --html iam_report.html

    # Dry run using mock data (no AWS credentials needed — for demo/CI)
    python main.py --mock
"""

import sys
import json
import argparse
import logging
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter

sys.path.insert(0, str(Path(__file__).parent))
from src.iam_auditor import IAMAuditor, Finding

logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(message)s",
    level=logging.INFO,
    datefmt="%Y-%m-%dT%H:%M:%S",
)
log = logging.getLogger(__name__)

SEVERITY_ORDER  = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
SEVERITY_COLORS = {"CRITICAL": "#e53e3e", "HIGH": "#dd6b20", "MEDIUM": "#d69e2e", "LOW": "#38a169", "INFO": "#3182ce"}
SEVERITY_ICONS  = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢", "INFO": "🔵"}


def mock_findings() -> list[Finding]:
    """Return sample findings for demo/CI use without real AWS credentials."""
    from src.iam_auditor import Finding
    return [
        Finding("IAM-001", "CRITICAL", "arn:aws:iam::root",
                "Root account has active access keys",
                "Root access keys grant unrestricted access and cannot be scoped.",
                "Delete all root account access keys immediately.", "CIS 1.4"),
        Finding("IAM-002", "HIGH", "arn:aws:iam::123456789012:user/jdoe",
                "Console user 'jdoe' has no MFA device",
                "jdoe can log into the AWS Console without MFA.",
                "Enforce MFA via IAM policy.", "CIS 1.10",
                {"username": "jdoe", "has_console_access": True}),
        Finding("IAM-003", "MEDIUM", "arn:aws:iam::123456789012:user/svc-deploy",
                "Access key for 'svc-deploy' is 124 days old",
                "Access key AKIA... has not been rotated in 124 days.",
                "Rotate access keys every 90 days.", "CIS 1.14",
                {"access_key_id": "AKIAIOSFODNN7EXAMPLE", "age_days": 124}),
        Finding("IAM-004", "HIGH", "arn:aws:iam::123456789012:user/bsmith",
                "User 'bsmith' has direct admin/inline policy",
                "IAM users should not have policies attached directly.",
                "Use IAM groups or roles instead.", "CIS 1.16",
                {"attached_policies": ["arn:aws:iam::aws:policy/AdministratorAccess"]}),
        Finding("IAM-007", "MEDIUM", "arn:aws:iam::account:password-policy",
                "Weak password policy: MinimumPasswordLength is 8",
                "Password policy does not meet CIS requirements.",
                "Update password policy to enforce length ≥14.", "CIS 1.8"),
    ]


def print_terminal_report(findings: list[Finding]) -> None:
    counts = Counter(f.severity for f in findings)
    sorted_f = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 9))

    print("\n" + "═" * 65)
    print("  AWS IAM SECURITY AUDITOR — FINDINGS REPORT")
    print("═" * 65)
    print(f"  Scanned  : {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")
    print(f"  Total    : {len(findings)} finding(s)")
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        n = counts.get(sev, 0)
        if n:
            print(f"  {SEVERITY_ICONS[sev]} {sev:<10}: {n}")
    print("═" * 65)

    for f in sorted_f:
        icon = SEVERITY_ICONS.get(f.severity, "⚪")
        print(f"\n{icon} [{f.severity}] {f.check_id} — {f.title}")
        print(f"   Resource    : {f.resource}")
        print(f"   Description : {f.description}")
        print(f"   Remediation : {f.remediation}")
        if f.cis_ref:
            print(f"   CIS Ref     : {f.cis_ref}")

    print("\n" + "═" * 65 + "\n")


def save_json(findings: list[Finding], path: str) -> None:
    report = {
        "tool":      "AWS IAM Security Auditor",
        "version":   "1.0.0",
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "summary":   {s: sum(1 for f in findings if f.severity == s)
                      for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]},
        "findings":  [f.to_dict() for f in findings],
    }
    Path(path).write_text(json.dumps(report, indent=2))
    log.info("JSON report saved → %s", path)


def save_html(findings: list[Finding], path: str) -> None:
    counts  = Counter(f.severity for f in findings)
    rows    = ""
    sorted_f = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 9))
    for f in sorted_f:
        color = SEVERITY_COLORS.get(f.severity, "#999")
        rows += f"""
        <tr>
          <td><span class="badge" style="background:{color}">{f.severity}</span></td>
          <td>{f.check_id}</td>
          <td>{f.title}</td>
          <td>{f.resource}</td>
          <td>{f.cis_ref}</td>
          <td>{f.remediation}</td>
        </tr>"""

    summary_cards = "".join(
        f'<div class="card" style="border-top:4px solid {SEVERITY_COLORS[s]}">'
        f'<div class="card-count">{counts.get(s,0)}</div>'
        f'<div class="card-label">{s}</div></div>'
        for s in ["CRITICAL","HIGH","MEDIUM","LOW"]
    )

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>AWS IAM Audit Report</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
         margin:0; padding:24px; background:#f7fafc; color:#2d3748; }}
  h1   {{ font-size:1.6rem; margin-bottom:4px; }}
  .meta {{ color:#718096; font-size:.9rem; margin-bottom:24px; }}
  .summary {{ display:flex; gap:16px; margin-bottom:32px; flex-wrap:wrap; }}
  .card {{ background:#fff; border-radius:8px; padding:16px 24px; min-width:110px;
           box-shadow:0 1px 3px rgba(0,0,0,.1); text-align:center; }}
  .card-count {{ font-size:2rem; font-weight:700; }}
  .card-label {{ font-size:.8rem; color:#718096; text-transform:uppercase; letter-spacing:.05em; }}
  table {{ width:100%; border-collapse:collapse; background:#fff;
           border-radius:8px; overflow:hidden; box-shadow:0 1px 3px rgba(0,0,0,.1); }}
  th    {{ background:#2d3748; color:#fff; padding:10px 14px; text-align:left; font-size:.85rem; }}
  td    {{ padding:10px 14px; font-size:.85rem; border-bottom:1px solid #e2e8f0; vertical-align:top; }}
  tr:last-child td {{ border-bottom:none; }}
  .badge {{ color:#fff; padding:2px 8px; border-radius:4px; font-size:.75rem; font-weight:600; white-space:nowrap; }}
</style>
</head>
<body>
<h1>AWS IAM Security Audit Report</h1>
<div class="meta">Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} &nbsp;|&nbsp; Total findings: {len(findings)}</div>
<div class="summary">{summary_cards}</div>
<table>
  <thead>
    <tr><th>Severity</th><th>ID</th><th>Finding</th><th>Resource</th><th>CIS Ref</th><th>Remediation</th></tr>
  </thead>
  <tbody>{rows}</tbody>
</table>
</body>
</html>"""

    Path(path).write_text(html)
    log.info("HTML report saved → %s", path)


def main():
    parser = argparse.ArgumentParser(
        description="AWS IAM Security Auditor — CIS Benchmark aligned"
    )
    parser.add_argument("--profile", default=None, help="AWS CLI profile name")
    parser.add_argument("--region",  default="us-east-1", help="AWS region (default: us-east-1)")
    parser.add_argument("--output",  default=None, help="Save JSON report to file")
    parser.add_argument("--html",    default=None, help="Save HTML report to file")
    parser.add_argument("--mock",    action="store_true",
                        help="Use mock data — no AWS credentials needed (demo mode)")
    args = parser.parse_args()

    if args.mock:
        log.info("Running in mock mode — using sample findings")
        findings = mock_findings()
    else:
        auditor  = IAMAuditor(profile=args.profile, region=args.region)
        findings = auditor.run_all()

    print_terminal_report(findings)

    if args.output:
        save_json(findings, args.output)
    if args.html:
        save_html(findings, args.html)


if __name__ == "__main__":
    main()
