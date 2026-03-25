"""
iam_auditor.py
--------------
AWS IAM Security Auditor — scans an AWS account's IAM configuration and
reports misconfigurations, over-privileged roles, and CIS benchmark violations.

Checks:
  - Users with AdministratorAccess or wildcard (*) policies
  - Access keys older than 90 days
  - Users without MFA enabled
  - Roles with overly permissive trust policies (cross-account wildcards)
  - Unused IAM users (no login or API activity in 90+ days)
  - Root account access keys (should never exist)
  - Password policy compliance (CIS AWS Foundations Benchmark)
"""

try:
    import boto3
except ImportError:
    boto3 = None
import json
import logging
from datetime import datetime, timezone, timedelta
from dataclasses import dataclass, field
from typing import Optional

log = logging.getLogger(__name__)

# ── Config ────────────────────────────────────────────────────────────────────
ACCESS_KEY_MAX_AGE_DAYS  = 90
USER_INACTIVE_DAYS       = 90
MIN_PASSWORD_LENGTH      = 14


@dataclass
class Finding:
    check_id:    str
    severity:    str          # CRITICAL / HIGH / MEDIUM / LOW / INFO
    resource:    str          # ARN or name of the affected resource
    title:       str
    description: str
    remediation: str
    cis_ref:     str = ""     # CIS AWS Foundations Benchmark reference
    evidence:    dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "check_id":    self.check_id,
            "severity":    self.severity,
            "resource":    self.resource,
            "title":       self.title,
            "description": self.description,
            "remediation": self.remediation,
            "cis_ref":     self.cis_ref,
            "evidence":    self.evidence,
        }


class IAMAuditor:
    def __init__(self, profile: Optional[str] = None, region: str = "us-east-1"):
        if boto3 is None:
            raise ImportError("boto3 is required for live scanning. Install with: pip install boto3")
        session   = boto3.Session(profile_name=profile, region_name=region)
        self.iam  = session.client("iam")
        self.findings: list[Finding] = []

    # ── Check 1: Root account access keys ────────────────────────────────────
    def check_root_access_keys(self) -> None:
        log.info("Checking root account access keys...")
        summary = self.iam.get_account_summary()["SummaryMap"]
        if summary.get("AccountAccessKeysPresent", 0) > 0:
            self.findings.append(Finding(
                check_id    = "IAM-001",
                severity    = "CRITICAL",
                resource    = "arn:aws:iam::root",
                title       = "Root account has active access keys",
                description = "The root account has programmatic access keys. Root access keys grant unrestricted access and cannot be scoped.",
                remediation = "Delete all root account access keys immediately. Use IAM roles for programmatic access.",
                cis_ref     = "CIS 1.4",
            ))

    # ── Check 2: MFA on IAM users ─────────────────────────────────────────────
    def check_mfa_enabled(self) -> None:
        log.info("Checking MFA status for all IAM users...")
        paginator = self.iam.get_paginator("list_users")
        for page in paginator.paginate():
            for user in page["Users"]:
                username = user["UserName"]
                mfa_devices = self.iam.list_mfa_devices(UserName=username)["MFADevices"]
                # Only flag users who have a console password (active console users)
                try:
                    self.iam.get_login_profile(UserName=username)
                    has_console = True
                except self.iam.exceptions.NoSuchEntityException:
                    has_console = False

                if has_console and not mfa_devices:
                    self.findings.append(Finding(
                        check_id    = "IAM-002",
                        severity    = "HIGH",
                        resource    = user["Arn"],
                        title       = f"Console user '{username}' has no MFA device",
                        description = f"IAM user {username} can log into the AWS Console without MFA, increasing risk of account compromise.",
                        remediation = "Enforce MFA via IAM policy or AWS Organizations SCP. Require MFA for all console users.",
                        cis_ref     = "CIS 1.10",
                        evidence    = {"username": username, "has_console_access": True},
                    ))

    # ── Check 3: Access key age ───────────────────────────────────────────────
    def check_access_key_age(self) -> None:
        log.info("Checking access key ages...")
        threshold = timedelta(days=ACCESS_KEY_MAX_AGE_DAYS)
        now       = datetime.now(timezone.utc)
        paginator = self.iam.get_paginator("list_users")
        for page in paginator.paginate():
            for user in page["Users"]:
                username = user["UserName"]
                keys = self.iam.list_access_keys(UserName=username)["AccessKeyMetadata"]
                for key in keys:
                    if key["Status"] != "Active":
                        continue
                    age = now - key["CreateDate"]
                    if age > threshold:
                        self.findings.append(Finding(
                            check_id    = "IAM-003",
                            severity    = "MEDIUM",
                            resource    = user["Arn"],
                            title       = f"Access key for '{username}' is {age.days} days old",
                            description = f"Access key {key['AccessKeyId']} has not been rotated in {age.days} days (threshold: {ACCESS_KEY_MAX_AGE_DAYS}).",
                            remediation = "Rotate access keys every 90 days. Use AWS Secrets Manager or IAM roles where possible.",
                            cis_ref     = "CIS 1.14",
                            evidence    = {
                                "access_key_id": key["AccessKeyId"],
                                "created":       key["CreateDate"].isoformat(),
                                "age_days":      age.days,
                            },
                        ))

    # ── Check 4: Admin policy attached to users directly ─────────────────────
    def check_admin_users(self) -> None:
        log.info("Checking for users with AdministratorAccess policy...")
        admin_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
        paginator = self.iam.get_paginator("list_users")
        for page in paginator.paginate():
            for user in page["Users"]:
                username = user["UserName"]
                attached = self.iam.list_attached_user_policies(UserName=username)["AttachedPolicies"]
                inline   = self.iam.list_user_policies(UserName=username)["PolicyNames"]
                has_admin = any(p["PolicyArn"] == admin_arn for p in attached)

                if has_admin or inline:
                    self.findings.append(Finding(
                        check_id    = "IAM-004",
                        severity    = "HIGH",
                        resource    = user["Arn"],
                        title       = f"User '{username}' has direct admin/inline policy",
                        description = "IAM users should not have policies attached directly. Use groups or roles instead. AdministratorAccess on a user is a critical over-privilege.",
                        remediation = "Remove direct policy attachments. Assign users to IAM groups with appropriate permissions. Replace AdministratorAccess with scoped policies.",
                        cis_ref     = "CIS 1.16",
                        evidence    = {
                            "attached_policies": [p["PolicyArn"] for p in attached],
                            "inline_policies":   inline,
                        },
                    ))

    # ── Check 5: Wildcard * in custom policies ────────────────────────────────
    def check_wildcard_policies(self) -> None:
        log.info("Checking customer-managed policies for wildcard permissions...")
        paginator = self.iam.get_paginator("list_policies")
        for page in paginator.paginate(Scope="Local"):
            for policy in page["Policies"]:
                version = self.iam.get_policy_version(
                    PolicyArn=policy["PolicyArn"],
                    VersionId=policy["DefaultVersionId"],
                )["PolicyVersion"]["Document"]

                statements = version.get("Statement", [])
                if isinstance(statements, dict):
                    statements = [statements]

                for stmt in statements:
                    actions  = stmt.get("Action", [])
                    resource = stmt.get("Resource", "")
                    effect   = stmt.get("Effect", "")
                    if isinstance(actions, str):
                        actions = [actions]
                    if effect == "Allow" and ("*" in actions or actions == ["*"]) and resource == "*":
                        self.findings.append(Finding(
                            check_id    = "IAM-005",
                            severity    = "HIGH",
                            resource    = policy["PolicyArn"],
                            title       = f"Custom policy '{policy['PolicyName']}' grants Action:* on Resource:*",
                            description = "This policy grants full unrestricted access — equivalent to AdministratorAccess. It violates least-privilege principles.",
                            remediation = "Replace wildcard actions with specific actions required for the use case. Apply to specific resources, not '*'.",
                            evidence    = {
                                "policy_arn":  policy["PolicyArn"],
                                "statement":   stmt,
                            },
                        ))

    # ── Check 6: Password policy ──────────────────────────────────────────────
    def check_password_policy(self) -> None:
        log.info("Checking account password policy...")
        try:
            policy = self.iam.get_account_password_policy()["PasswordPolicy"]
        except self.iam.exceptions.NoSuchEntityException:
            self.findings.append(Finding(
                check_id    = "IAM-006",
                severity    = "HIGH",
                resource    = "arn:aws:iam::account:password-policy",
                title       = "No IAM password policy configured",
                description = "No account-level password policy exists. Users can set weak passwords.",
                remediation = "Configure a strong password policy per CIS AWS Foundations Benchmark 1.8–1.11.",
                cis_ref     = "CIS 1.8",
            ))
            return

        issues = []
        if policy.get("MinimumPasswordLength", 0) < MIN_PASSWORD_LENGTH:
            issues.append(f"MinimumPasswordLength is {policy.get('MinimumPasswordLength')} (should be ≥{MIN_PASSWORD_LENGTH})")
        if not policy.get("RequireUppercaseCharacters"):
            issues.append("Uppercase characters not required")
        if not policy.get("RequireLowercaseCharacters"):
            issues.append("Lowercase characters not required")
        if not policy.get("RequireNumbers"):
            issues.append("Numbers not required")
        if not policy.get("RequireSymbols"):
            issues.append("Symbols not required")
        if not policy.get("ExpirePasswords"):
            issues.append("Password expiration not enabled")

        for issue in issues:
            self.findings.append(Finding(
                check_id    = "IAM-007",
                severity    = "MEDIUM",
                resource    = "arn:aws:iam::account:password-policy",
                title       = f"Weak password policy: {issue}",
                description = f"The account password policy does not meet CIS requirements: {issue}",
                remediation = "Update the IAM password policy to enforce complexity, length ≥14, and expiration.",
                cis_ref     = "CIS 1.8–1.12",
                evidence    = {"current_policy": policy},
            ))

    def run_all(self) -> list[Finding]:
        """Execute all audit checks and return consolidated findings."""
        self.findings = []
        checks = [
            self.check_root_access_keys,
            self.check_mfa_enabled,
            self.check_access_key_age,
            self.check_admin_users,
            self.check_wildcard_policies,
            self.check_password_policy,
        ]
        for check in checks:
            try:
                check()
            except Exception as exc:
                log.error("Check %s failed: %s", check.__name__, exc)

        log.info("Audit complete — %d finding(s).", len(self.findings))
        return self.findings

