#!/usr/bin/env python3
"""
scripts/policy_gate.py - Supply Chain Security Policy Gate

Evaluates Trivy (filesystem and container image) and Gitleaks scan reports
against a configurable security policy, enforcing vulnerability severity thresholds
and secret detection gates with time-bounded exception allowlisting.

Standard Library only: requires Python 3.8+ without external dependencies.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "UNKNOWN": 0,
}


@dataclass
class VulnerabilityFinding:
    id: str
    package: str
    installed_version: str
    fixed_version: str
    severity: str
    title: str
    target: str
    exempted: bool = False
    exemption_reason: str | None = None
    exemption_ticket: str | None = None


@dataclass
class SecretFinding:
    rule_id: str
    description: str
    file: str
    line: int
    secret_masked: str
    exempted: bool = False
    exemption_reason: str | None = None
    exemption_ticket: str | None = None


@dataclass
class PolicyException:
    id: str
    type: str  # "vulnerability" or "secret"
    package: str | None = None
    file: str | None = None
    expires_on: str = ""
    reason: str = ""
    ticket: str = ""
    approved_by: str = ""

    def is_expired(self, current_date: datetime.date) -> bool:
        if not self.expires_on:
            return False
        try:
            exp_date = datetime.date.fromisoformat(self.expires_on)
            return current_date > exp_date
        except ValueError:
            # Malformed date strings are treated as expired for safety
            return True


@dataclass
class EvaluationSummary:
    timestamp: str
    policy_threshold: str
    fail_on_secrets: bool
    current_date: str
    passed: bool
    total_vulns_scanned: int = 0
    blocking_vulns_count: int = 0
    exempted_vulns_count: int = 0
    total_secrets_scanned: int = 0
    blocking_secrets_count: int = 0
    exempted_secrets_count: int = 0
    expired_exceptions_count: int = 0
    blocking_vulnerabilities: list[dict[str, Any]] = field(default_factory=list)
    exempted_vulnerabilities: list[dict[str, Any]] = field(default_factory=list)
    blocking_secrets: list[dict[str, Any]] = field(default_factory=list)
    exempted_secrets: list[dict[str, Any]] = field(default_factory=list)
    expired_exceptions: list[dict[str, Any]] = field(default_factory=list)


def mask_secret(secret: str) -> str:
    """Mask sensitive string content for safe reporting."""
    if not secret:
        return "[EMPTY]"
    if len(secret) <= 6:
        return "[REDACTED]"
    return secret[:3] + "..." + secret[-3:]


def parse_exceptions(exceptions_path: str | None, current_date: datetime.date) -> tuple[list[PolicyException], list[PolicyException]]:
    """Parse exceptions file into active and expired exceptions lists."""
    if not exceptions_path or not os.path.exists(exceptions_path):
        return [], []

    try:
        with open(exceptions_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (json.JSONDecodeError, OSError) as e:
        sys.stderr.write(f"ERROR: Failed to parse exceptions file '{exceptions_path}': {e}\n")
        sys.exit(2)

    raw_exceptions = data.get("exceptions", [])
    active: list[PolicyException] = []
    expired: list[PolicyException] = []

    for item in raw_exceptions:
        exc = PolicyException(
            id=item.get("id", "").strip(),
            type=item.get("type", "vulnerability").strip().lower(),
            package=item.get("package", "").strip() if item.get("package") else None,
            file=item.get("file", "").strip() if item.get("file") else None,
            expires_on=item.get("expires_on", "").strip(),
            reason=item.get("reason", "").strip(),
            ticket=item.get("ticket", "").strip(),
            approved_by=item.get("approved_by", "").strip(),
        )
        if exc.is_expired(current_date):
            expired.append(exc)
        else:
            active.append(exc)

    return active, expired


def parse_trivy_report(report_path: str | None) -> list[VulnerabilityFinding]:
    """Parse Trivy JSON output and extract normalized vulnerability findings."""
    if not report_path or not os.path.exists(report_path):
        return []

    try:
        with open(report_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (json.JSONDecodeError, OSError) as e:
        sys.stderr.write(f"ERROR: Failed to parse Trivy report '{report_path}': {e}\n")
        sys.exit(2)

    findings: list[VulnerabilityFinding] = []
    results = data.get("Results") or []
    for res in results:
        target = res.get("Target", "unknown")
        for vuln in res.get("Vulnerabilities") or []:
            findings.append(
                VulnerabilityFinding(
                    id=vuln.get("VulnerabilityID", "UNKNOWN"),
                    package=vuln.get("PkgName", "unknown"),
                    installed_version=vuln.get("InstalledVersion", "unknown"),
                    fixed_version=vuln.get("FixedVersion", "none"),
                    severity=vuln.get("Severity", "UNKNOWN").upper(),
                    title=vuln.get("Title", vuln.get("Description", "")[:80]),
                    target=target,
                )
            )
    return findings


def parse_gitleaks_report(report_path: str | None) -> list[SecretFinding]:
    """Parse Gitleaks JSON report and extract normalized secret findings."""
    if not report_path or not os.path.exists(report_path):
        return []

    try:
        with open(report_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (json.JSONDecodeError, OSError) as e:
        sys.stderr.write(f"ERROR: Failed to parse Gitleaks report '{report_path}': {e}\n")
        sys.exit(2)

    findings: list[SecretFinding] = []
    if not isinstance(data, list):
        return findings

    for item in data:
        findings.append(
            SecretFinding(
                rule_id=item.get("RuleID", "unknown-rule"),
                description=item.get("Description", "Secret detected"),
                file=item.get("File", "unknown"),
                line=item.get("StartLine", 0),
                secret_masked=mask_secret(item.get("Secret", "")),
            )
        )
    return findings


def evaluate_policy(
    trivy_findings: list[VulnerabilityFinding],
    gitleaks_findings: list[SecretFinding],
    active_exceptions: list[PolicyException],
    expired_exceptions: list[PolicyException],
    fail_severity: str,
    fail_on_secrets: bool,
    current_date: datetime.date,
) -> EvaluationSummary:
    """Evaluate all findings against threshold and active exemptions."""
    threshold_weight = SEVERITY_WEIGHTS.get(fail_severity.upper(), 4)

    blocking_vulns: list[VulnerabilityFinding] = []
    exempted_vulns: list[VulnerabilityFinding] = []

    for v in trivy_findings:
        vuln_weight = SEVERITY_WEIGHTS.get(v.severity.upper(), 0)
        if vuln_weight >= threshold_weight:
            # Check for active exception
            matched_exc = None
            for exc in active_exceptions:
                if (
                    exc.type == "vulnerability"
                    and exc.id.upper() == v.id.upper()
                    and (exc.package is None or exc.package.lower() == v.package.lower())
                ):
                    matched_exc = exc
                    break

            if matched_exc:
                v.exempted = True
                v.exemption_reason = matched_exc.reason
                v.exemption_ticket = matched_exc.ticket
                exempted_vulns.append(v)
            else:
                blocking_vulns.append(v)

    blocking_secrets: list[SecretFinding] = []
    exempted_secrets: list[SecretFinding] = []

    for s in gitleaks_findings:
        matched_exc = None
        for exc in active_exceptions:
            if (
                exc.type == "secret"
                and exc.id.lower() == s.rule_id.lower()
                and (exc.file is None or exc.file.strip("/") in s.file.strip("/"))
            ):
                matched_exc = exc
                break

        if matched_exc:
            s.exempted = True
            s.exemption_reason = matched_exc.reason
            s.exemption_ticket = matched_exc.ticket
            exempted_secrets.append(s)
        else:
            if fail_on_secrets:
                blocking_secrets.append(s)

    passed = len(blocking_vulns) == 0 and len(blocking_secrets) == 0

    return EvaluationSummary(
        timestamp=datetime.datetime.now(datetime.UTC).isoformat(),
        policy_threshold=fail_severity.upper(),
        fail_on_secrets=fail_on_secrets,
        current_date=current_date.isoformat(),
        passed=passed,
        total_vulns_scanned=len(trivy_findings),
        blocking_vulns_count=len(blocking_vulns),
        exempted_vulns_count=len(exempted_vulns),
        total_secrets_scanned=len(gitleaks_findings),
        blocking_secrets_count=len(blocking_secrets),
        exempted_secrets_count=len(exempted_secrets),
        expired_exceptions_count=len(expired_exceptions),
        blocking_vulnerabilities=[asdict(v) for v in blocking_vulns],
        exempted_vulnerabilities=[asdict(v) for v in exempted_vulns],
        blocking_secrets=[asdict(s) for s in blocking_secrets],
        exempted_secrets=[asdict(s) for s in exempted_secrets],
        expired_exceptions=[asdict(e) for e in expired_exceptions],
    )


def print_report(summary: EvaluationSummary) -> None:
    """Print readable human summary to stdout."""
    bar = "=" * 78
    sub_bar = "-" * 78

    print(bar)
    print("           SUPPLY CHAIN SECURITY POLICY GATE EVALUATION REPORT")
    print(bar)
    print(f"Policy Threshold    : >= {summary.policy_threshold}")
    print(f"Fail on Secrets     : {summary.fail_on_secrets}")
    print(f"Evaluation Date     : {summary.current_date}")
    print(f"Total Vulns Scanned : {summary.total_vulns_scanned}")
    print(f"Total Secrets Found : {summary.total_secrets_scanned}")
    print(sub_bar)

    if summary.expired_exceptions:
        print("\n[!] EXPIRED POLICY EXCEPTIONS REJECTED:")
        for exc in summary.expired_exceptions:
            print(f"    - {exc['id']} (type: {exc['type']}, expired: {exc['expires_on']}, ticket: {exc['ticket']})")
            print(f"      Reason: {exc['reason']}")

    if summary.exempted_vulnerabilities or summary.exempted_secrets:
        print("\n[*] ACTIVE EXCEPTIONS APPLIED (NON-BLOCKING):")
        for v in summary.exempted_vulnerabilities:
            print(f"    - [VULN] {v['id']} ({v['severity']}) in {v['package']} (ticket: {v['exemption_ticket']})")
            print(f"      Justification: {v['exemption_reason']}")
        for s in summary.exempted_secrets:
            print(f"    - [SECRET] {s['rule_id']} in {s['file']}:{s['line']} (ticket: {s['exemption_ticket']})")
            print(f"      Justification: {s['exemption_reason']}")

    if summary.blocking_vulnerabilities:
        print("\n[X] BLOCKING VULNERABILITIES DETECTED:")
        for v in summary.blocking_vulnerabilities:
            fix = f" (fixed in: {v['fixed_version']})" if v['fixed_version'] != 'none' else ""
            print(f"    - [{v['severity']}] {v['id']} | Package: {v['package']}@{v['installed_version']}{fix}")
            print(f"      Target: {v['target']}")
            print(f"      Title : {v['title']}")

    if summary.blocking_secrets:
        print("\n[X] BLOCKING SECRETS DETECTED:")
        for s in summary.blocking_secrets:
            print(f"    - Rule: {s['rule_id']} | File: {s['file']}:{s['line']}")
            print(f"      Masked: {s['secret_masked']} ({s['description']})")

    print(sub_bar)
    if summary.passed:
        print("VERDICT: PASSED (0 blocking vulnerabilities, 0 blocking secrets)")
    else:
        print(f"VERDICT: FAILED ({summary.blocking_vulns_count} blocking vulnerabilities, "
              f"{summary.blocking_secrets_count} blocking secrets)")
    print(bar)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Supply chain security policy gate enforcing vulnerability thresholds and secret checks."
    )
    parser.add_argument("--trivy-image", dest="trivy_image", help="Path to Trivy image scan JSON report")
    parser.add_argument("--trivy-fs", dest="trivy_fs", help="Path to Trivy filesystem scan JSON report")
    parser.add_argument("--gitleaks", dest="gitleaks", help="Path to Gitleaks JSON report")
    parser.add_argument("--exceptions", dest="exceptions", help="Path to policy exceptions JSON file")
    parser.add_argument(
        "--fail-severity",
        dest="fail_severity",
        default="CRITICAL",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        help="Minimum vulnerability severity to trigger a gate failure (default: CRITICAL)",
    )
    parser.add_argument(
        "--fail-on-secrets",
        dest="fail_on_secrets",
        action="store_true",
        default=True,
        help="Fail pipeline if unexempted secrets are found (default: True)",
    )
    parser.add_argument(
        "--no-fail-on-secrets",
        dest="fail_on_secrets",
        action="store_false",
        help="Do not fail pipeline on secret findings",
    )
    parser.add_argument(
        "--current-date",
        dest="current_date",
        default=None,
        help="Override current date YYYY-MM-DD for deterministic testing of expiration logic",
    )
    parser.add_argument(
        "--output-summary",
        dest="output_summary",
        default=None,
        help="Path to write JSON summary of evaluation",
    )

    args = parser.parse_args()

    # Determine current date
    if args.current_date:
        try:
            curr_date = datetime.date.fromisoformat(args.current_date)
        except ValueError:
            sys.stderr.write(f"ERROR: Invalid date format for --current-date: '{args.current_date}'. Use YYYY-MM-DD.\n")
            sys.exit(2)
    else:
        curr_date = datetime.date.today()

    # Load exceptions
    active_exc, expired_exc = parse_exceptions(args.exceptions, curr_date)

    # Collect findings
    vuln_findings: list[VulnerabilityFinding] = []
    if args.trivy_fs:
        vuln_findings.extend(parse_trivy_report(args.trivy_fs))
    if args.trivy_image:
        vuln_findings.extend(parse_trivy_report(args.trivy_image))

    secret_findings: list[SecretFinding] = []
    if args.gitleaks:
        secret_findings.extend(parse_gitleaks_report(args.gitleaks))

    # Evaluate
    summary = evaluate_policy(
        trivy_findings=vuln_findings,
        gitleaks_findings=secret_findings,
        active_exceptions=active_exc,
        expired_exceptions=expired_exc,
        fail_severity=args.fail_severity,
        fail_on_secrets=args.fail_on_secrets,
        current_date=curr_date,
    )

    # Print human report
    print_report(summary)

    # Write summary artifact if requested
    if args.output_summary:
        try:
            out_path = Path(args.output_summary)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            with open(out_path, "w", encoding="utf-8") as f:
                json.dump(asdict(summary), f, indent=2)
            print(f"[+] Policy evaluation summary written to: {args.output_summary}")
        except OSError as e:
            sys.stderr.write(f"WARNING: Could not write output summary to '{args.output_summary}': {e}\n")

    sys.exit(0 if summary.passed else 1)


if __name__ == "__main__":
    main()
