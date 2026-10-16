#!/usr/bin/env python3
"""
tests/test_policy_gate.py - Unit Tests for Supply Chain Security Policy Gate

Covers pass/fail criteria, threshold enforcement, active and expired exemptions,
secret detection gating, and error handling.
"""

import datetime
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

# Ensure scripts directory is importable
REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import policy_gate


class TestPolicyGateLogic(unittest.TestCase):
    """Direct unit tests of policy_gate functions and classes."""

    def setUp(self):
        self.fixtures_dir = REPO_ROOT / "tests" / "fixtures"
        self.clean_trivy = str(self.fixtures_dir / "trivy-clean.json")
        self.crit_trivy = str(self.fixtures_dir / "trivy-critical.json")
        self.high_trivy = str(self.fixtures_dir / "trivy-high.json")
        self.clean_gitleaks = str(self.fixtures_dir / "gitleaks-clean.json")
        self.leak_gitleaks = str(self.fixtures_dir / "gitleaks-leak.json")
        self.active_exc = str(self.fixtures_dir / "exceptions-active.json")
        self.expired_exc = str(self.fixtures_dir / "exceptions-expired.json")
        self.ref_date = datetime.date(2026, 10, 17)

    def test_clean_reports_pass(self):
        vulns = policy_gate.parse_trivy_report(self.clean_trivy)
        secrets = policy_gate.parse_gitleaks_report(self.clean_gitleaks)
        summary = policy_gate.evaluate_policy(
            trivy_findings=vulns,
            gitleaks_findings=secrets,
            active_exceptions=[],
            expired_exceptions=[],
            fail_severity="CRITICAL",
            fail_on_secrets=True,
            current_date=self.ref_date,
        )
        self.assertTrue(summary.passed)
        self.assertEqual(summary.blocking_vulns_count, 0)
        self.assertEqual(summary.blocking_secrets_count, 0)

    def test_critical_vuln_blocks_under_critical_threshold(self):
        vulns = policy_gate.parse_trivy_report(self.crit_trivy)
        summary = policy_gate.evaluate_policy(
            trivy_findings=vulns,
            gitleaks_findings=[],
            active_exceptions=[],
            expired_exceptions=[],
            fail_severity="CRITICAL",
            fail_on_secrets=True,
            current_date=self.ref_date,
        )
        self.assertFalse(summary.passed)
        self.assertEqual(summary.blocking_vulns_count, 1)
        self.assertEqual(summary.blocking_vulnerabilities[0]["id"], "CVE-2021-25289")

    def test_high_vuln_passes_under_critical_threshold(self):
        vulns = policy_gate.parse_trivy_report(self.high_trivy)
        summary = policy_gate.evaluate_policy(
            trivy_findings=vulns,
            gitleaks_findings=[],
            active_exceptions=[],
            expired_exceptions=[],
            fail_severity="CRITICAL",
            fail_on_secrets=True,
            current_date=self.ref_date,
        )
        self.assertTrue(summary.passed)
        self.assertEqual(summary.blocking_vulns_count, 0)

    def test_high_vuln_fails_under_high_threshold(self):
        vulns = policy_gate.parse_trivy_report(self.high_trivy)
        summary = policy_gate.evaluate_policy(
            trivy_findings=vulns,
            gitleaks_findings=[],
            active_exceptions=[],
            expired_exceptions=[],
            fail_severity="HIGH",
            fail_on_secrets=True,
            current_date=self.ref_date,
        )
        self.assertFalse(summary.passed)
        self.assertEqual(summary.blocking_vulns_count, 1)
        self.assertEqual(summary.blocking_vulnerabilities[0]["id"], "CVE-2021-33503")

    def test_secret_leak_blocks_by_default(self):
        secrets = policy_gate.parse_gitleaks_report(self.leak_gitleaks)
        summary = policy_gate.evaluate_policy(
            trivy_findings=[],
            gitleaks_findings=secrets,
            active_exceptions=[],
            expired_exceptions=[],
            fail_severity="CRITICAL",
            fail_on_secrets=True,
            current_date=self.ref_date,
        )
        self.assertFalse(summary.passed)
        self.assertEqual(summary.blocking_secrets_count, 1)
        self.assertEqual(summary.blocking_secrets[0]["rule_id"], "slack-webhook-url")

    def test_secret_leak_ignored_when_disabled(self):
        secrets = policy_gate.parse_gitleaks_report(self.leak_gitleaks)
        summary = policy_gate.evaluate_policy(
            trivy_findings=[],
            gitleaks_findings=secrets,
            active_exceptions=[],
            expired_exceptions=[],
            fail_severity="CRITICAL",
            fail_on_secrets=False,
            current_date=self.ref_date,
        )
        self.assertTrue(summary.passed)
        self.assertEqual(summary.blocking_secrets_count, 0)

    def test_active_exception_exempts_critical_vuln(self):
        vulns = policy_gate.parse_trivy_report(self.crit_trivy)
        active, expired = policy_gate.parse_exceptions(self.active_exc, self.ref_date)
        summary = policy_gate.evaluate_policy(
            trivy_findings=vulns,
            gitleaks_findings=[],
            active_exceptions=active,
            expired_exceptions=expired,
            fail_severity="CRITICAL",
            fail_on_secrets=True,
            current_date=self.ref_date,
        )
        self.assertTrue(summary.passed)
        self.assertEqual(summary.blocking_vulns_count, 0)
        self.assertEqual(summary.exempted_vulns_count, 1)
        self.assertEqual(summary.exempted_vulnerabilities[0]["id"], "CVE-2021-25289")

    def test_expired_exception_fails_to_exempt(self):
        vulns = policy_gate.parse_trivy_report(self.crit_trivy)
        active, expired = policy_gate.parse_exceptions(self.expired_exc, self.ref_date)
        summary = policy_gate.evaluate_policy(
            trivy_findings=vulns,
            gitleaks_findings=[],
            active_exceptions=active,
            expired_exceptions=expired,
            fail_severity="CRITICAL",
            fail_on_secrets=True,
            current_date=self.ref_date,
        )
        self.assertFalse(summary.passed)
        self.assertEqual(summary.blocking_vulns_count, 1)
        self.assertEqual(summary.expired_exceptions_count, 2)

    def test_secret_active_exception_passes(self):
        secrets = policy_gate.parse_gitleaks_report(self.leak_gitleaks)
        active, expired = policy_gate.parse_exceptions(self.active_exc, self.ref_date)
        summary = policy_gate.evaluate_policy(
            trivy_findings=[],
            gitleaks_findings=secrets,
            active_exceptions=active,
            expired_exceptions=expired,
            fail_severity="CRITICAL",
            fail_on_secrets=True,
            current_date=self.ref_date,
        )
        self.assertTrue(summary.passed)
        self.assertEqual(summary.blocking_secrets_count, 0)
        self.assertEqual(summary.exempted_secrets_count, 1)


class TestPolicyGateCLI(unittest.TestCase):
    """End-to-end CLI invocation tests via subprocess."""

    def setUp(self):
        self.fixtures_dir = REPO_ROOT / "tests" / "fixtures"
        self.cli_path = str(REPO_ROOT / "scripts" / "policy_gate.py")
        self.clean_trivy = str(self.fixtures_dir / "trivy-clean.json")
        self.crit_trivy = str(self.fixtures_dir / "trivy-critical.json")
        self.leak_gitleaks = str(self.fixtures_dir / "gitleaks-leak.json")
        self.active_exc = str(self.fixtures_dir / "exceptions-active.json")
        self.expired_exc = str(self.fixtures_dir / "exceptions-expired.json")

    def run_cli(self, args: list) -> subprocess.CompletedProcess:
        cmd = [sys.executable, self.cli_path] + args
        return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def test_cli_clean_pass(self):
        res = self.run_cli(["--trivy-image", self.clean_trivy])
        self.assertEqual(res.returncode, 0)
        self.assertIn("VERDICT: PASSED", res.stdout)

    def test_cli_critical_fail(self):
        res = self.run_cli(["--trivy-image", self.crit_trivy])
        self.assertEqual(res.returncode, 1)
        self.assertIn("VERDICT: FAILED", res.stdout)
        self.assertIn("CVE-2021-25289", res.stdout)

    def test_cli_secret_leak_fail(self):
        res = self.run_cli(["--gitleaks", self.leak_gitleaks])
        self.assertEqual(res.returncode, 1)
        self.assertIn("VERDICT: FAILED", res.stdout)
        self.assertIn("slack-webhook-url", res.stdout)

    def test_cli_active_exceptions_pass(self):
        res = self.run_cli([
            "--trivy-image", self.crit_trivy,
            "--gitleaks", self.leak_gitleaks,
            "--exceptions", self.active_exc,
            "--current-date", "2026-10-17"
        ])
        self.assertEqual(res.returncode, 0)
        self.assertIn("VERDICT: PASSED", res.stdout)
        self.assertIn("ACTIVE EXCEPTIONS APPLIED", res.stdout)

    def test_cli_expired_exceptions_fail(self):
        res = self.run_cli([
            "--trivy-image", self.crit_trivy,
            "--exceptions", self.expired_exc,
            "--current-date", "2026-10-17"
        ])
        self.assertEqual(res.returncode, 1)
        self.assertIn("EXPIRED POLICY EXCEPTIONS REJECTED", res.stdout)
        self.assertIn("VERDICT: FAILED", res.stdout)

    def test_cli_output_summary_file(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            tmp_path = tmp.name
        try:
            res = self.run_cli([
                "--trivy-image", self.clean_trivy,
                "--output-summary", tmp_path
            ])
            self.assertEqual(res.returncode, 0)
            self.assertTrue(os.path.exists(tmp_path))
            with open(tmp_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            self.assertTrue(data["passed"])
            self.assertEqual(data["blocking_vulns_count"], 0)
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)

    def test_cli_malformed_json_exits_code_2(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False, mode="w") as tmp:
            tmp.write("{ invalid json")
            tmp_path = tmp.name
        try:
            res = self.run_cli(["--trivy-image", tmp_path])
            self.assertEqual(res.returncode, 2)
            self.assertIn("ERROR: Failed to parse Trivy report", res.stderr)
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)


if __name__ == "__main__":
    unittest.main()
