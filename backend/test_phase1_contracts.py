import json
import os
import re
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from app.api import policies
from app.api.events import DEFAULT_API_KEY
from app.engines.detector import DetectionEngine
from app.models.event import Action, EndpointEvent, EventType, Severity


def _run_coro_sync(coro):
    """Advance a coroutine without spawning an asyncio event loop socketpair."""
    try:
        coro.send(None)
    except StopIteration as exc:
        return exc.value
    raise RuntimeError("Unexpected await inside offline sync test")


class TestPhase1Contracts(unittest.TestCase):
    def setUp(self):
        self.rules_path = os.path.join(
            os.path.dirname(__file__), "app", "engines", "compliance_rules.json"
        )
        with open(self.rules_path, "r", encoding="utf-8") as f:
            self.rules = json.load(f)
        self.engine = DetectionEngine()
        self.headers = {"X-API-Key": DEFAULT_API_KEY}

    def test_rules_compile_and_are_rust_re2_compatible(self):
        self.assertEqual(len(self.rules), len({r["name"] for r in self.rules}))
        self.assertEqual(len(self.rules), len({r["rule_id"] for r in self.rules}))
        self.assertEqual(len(self.rules), len({r["regex"] for r in self.rules}))

        for rule in self.rules:
            pattern = rule["regex"]
            compiled = re.compile(pattern, re.IGNORECASE)
            self.assertIsNone(compiled.search(""), f"{rule['name']} matched empty string")
            for unsupported in ("(?=", "(?!", "(?<=", "(?<!"):
                self.assertNotIn(unsupported, pattern, f"{rule['name']} uses lookaround")
            self.assertIsNone(
                re.search(r"\\[1-9]", pattern),
                f"{rule['name']} uses backreference unsupported by Rust regex",
            )

    def test_policy_sync_fallback_matches_rust_contract(self):
        with patch("app.api.policies.db_enabled", return_value=False):
            body = _run_coro_sync(policies.sync_policies(api_key=DEFAULT_API_KEY)).model_dump()
        self.assertEqual(body["source"], "json_fallback")
        self.assertEqual(len(body["rules"]), len(self.rules))
        for rule in body["rules"]:
            self.assertIn("rule_id", rule)
            self.assertIn("name", rule)
            self.assertIn("regex_pattern", rule)
            self.assertNotIn("pattern", rule)
            self.assertIn("severity", rule)
            self.assertIn("action", rule)

    def test_policy_sync_db_first_when_rows_exist(self):
        fake_rows = [
            {
                "rule_id": "DB-001",
                "name": "DB_TEST_RULE",
                "regex_pattern": r"\bSECRET-[0-9]{6}\b",
                "data_class": "RESTRICTED",
                "severity": "CRITICAL",
                "action": "BLOCK",
                "frameworks": ["GDPR"],
                "version": "v2.2.0-db",
            }
        ]
        with patch("app.api.policies.db_enabled", return_value=True), patch(
            "app.api.policies.query_all", return_value=fake_rows
        ):
            body = _run_coro_sync(policies.sync_policies(api_key=DEFAULT_API_KEY)).model_dump()
        self.assertEqual(body["source"], "database")
        self.assertEqual(body["version"], "v2.2.0-db")
        self.assertEqual(body["rules"][0]["regex_pattern"], r"\bSECRET-[0-9]{6}\b")

    def test_rust_event_and_severity_contract_parity(self):
        rust_event_types = [
            "FILE_CREATED",
            "FILE_MODIFIED",
            "FILE_DELETED",
            "FILE_RENAMED",
            "USB_CONNECTED",
            "USB_DISCONNECTED",
            "USB_STORAGE_MOUNTED",
            "USB_STORAGE_UNMOUNTED",
            "FILE_TRANSFER_TO_USB",
            "FILE_TRANSFER_FROM_USB",
            "CLIPBOARD_COPIED",
            "SENSITIVE_PRINT_BLOCKED",
            "SCREENSHOT_BLOCKED",
        ]
        for idx, et in enumerate(rust_event_types):
            payload = {
                "event_id": f"evt-{idx}",
                "timestamp": "2026-12-27T15:00:00Z",
                "event_type": et,
                "severity": "WARNING",
                "hostname": "WIN-TEST-01",
                "action": "BLOCK",
                "destination_path": "E:\\secret.txt",
            }
            ev = EndpointEvent.model_validate(payload)
            self.assertEqual(ev.event_type, EventType(et))
            self.assertEqual(ev.severity, Severity.WARNING)
            self.assertEqual(ev.action, Action.BLOCK)
            self.assertEqual(ev.dest_path, "E:\\secret.txt")

    def test_no_false_positives_on_benign_strings(self):
        benign_samples = [
            "hello",
            "2026-12-27",
            "Order 123 shipped",
            "abcdef12",
        ]
        for sample in benign_samples:
            findings = self.engine.scan_text(sample)
            self.assertEqual(
                findings,
                [],
                f"Benign sample {sample!r} triggered false positives: {findings}",
            )

    def test_true_positives_still_detected(self):
        cases = {
            "PCI_CVV": "Card CVV: 842",
            "SEC_BASIC_AUTH": "Authorization: Basic dXNlcjpwYXNzMTIz",
            "FIN_UK_SORT_CODE": "Sort Code: 12-34-56",
            "FIN_SWIFT_BIC": "SWIFT: DEUTDEFF500",
            "PII_PASSPORT_NUMBER": "Passport No: AB1234567",
            "SEC_AWS_SECRET_KEY": "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        }
        for expected_detector, text in cases.items():
            detectors = [f["detector"] for f in self.engine.scan_text(text)]
            self.assertIn(
                expected_detector,
                detectors,
                f"Expected {expected_detector} on {text!r}, got {detectors}",
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
