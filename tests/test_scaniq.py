"""
ScanIQ — Unit Tests
Tests core scanner logic without making real network calls.
Author: Sunny Bhardwaj
"""

import unittest
from unittest.mock import patch, MagicMock
from src.ai.analyzer import _calculate_risk_score
from src.scanner.web_scanner import REQUIRED_HEADERS, SENSITIVE_FILES


class TestRiskScoring(unittest.TestCase):

    def test_critical_findings_score_high(self):
        findings = [
            {"severity": "CRITICAL"},
            {"severity": "CRITICAL"},
        ]
        result = _calculate_risk_score(findings)
        self.assertGreaterEqual(result["score"], 25)
        self.assertIn(result["level"], ["MEDIUM", "HIGH", "CRITICAL"])

    def test_no_findings_score_zero(self):
        result = _calculate_risk_score([])
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["level"], "LOW")

    def test_mixed_findings(self):
        findings = [
            {"severity": "HIGH"},
            {"severity": "MEDIUM"},
            {"severity": "LOW"},
            {"severity": "INFO"},
        ]
        result = _calculate_risk_score(findings)
        self.assertIn(result["level"], ["LOW", "MEDIUM", "HIGH", "CRITICAL"])
        self.assertGreater(result["score"], 0)

    def test_severity_counts_correct(self):
        findings = [
            {"severity": "CRITICAL"},
            {"severity": "HIGH"},
            {"severity": "HIGH"},
            {"severity": "MEDIUM"},
        ]
        result = _calculate_risk_score(findings)
        self.assertEqual(result["severity_counts"]["CRITICAL"], 1)
        self.assertEqual(result["severity_counts"]["HIGH"], 2)
        self.assertEqual(result["severity_counts"]["MEDIUM"], 1)

    def test_score_capped_at_100(self):
        findings = [{"severity": "CRITICAL"}] * 10
        result = _calculate_risk_score(findings)
        self.assertLessEqual(result["score"], 100)


class TestWebScannerConfig(unittest.TestCase):

    def test_required_headers_defined(self):
        self.assertIn("Strict-Transport-Security", REQUIRED_HEADERS)
        self.assertIn("Content-Security-Policy", REQUIRED_HEADERS)
        self.assertIn("X-Frame-Options", REQUIRED_HEADERS)

    def test_sensitive_files_defined(self):
        self.assertIn("/.env", SENSITIVE_FILES)
        self.assertIn("/.git/config", SENSITIVE_FILES)
        self.assertIn("/wp-config.php", SENSITIVE_FILES)

    def test_minimum_headers_covered(self):
        self.assertGreaterEqual(len(REQUIRED_HEADERS), 5)

    def test_minimum_sensitive_files_covered(self):
        self.assertGreaterEqual(len(SENSITIVE_FILES), 10)


class TestNetworkScanner(unittest.TestCase):

    def test_risky_services_defined(self):
        from src.scanner.network_scanner import RISKY_SERVICES
        self.assertIn(21, RISKY_SERVICES)   # FTP
        self.assertIn(23, RISKY_SERVICES)   # Telnet
        self.assertIn(3306, RISKY_SERVICES)  # MySQL
        self.assertIn(6379, RISKY_SERVICES)  # Redis

    def test_critical_services_marked_correctly(self):
        from src.scanner.network_scanner import RISKY_SERVICES
        self.assertEqual(RISKY_SERVICES[23]["risk"], "CRITICAL")  # Telnet
        self.assertEqual(RISKY_SERVICES[6379]["risk"], "CRITICAL")  # Redis
        self.assertEqual(RISKY_SERVICES[2375]["risk"], "CRITICAL")  # Docker


if __name__ == "__main__":
    unittest.main()
