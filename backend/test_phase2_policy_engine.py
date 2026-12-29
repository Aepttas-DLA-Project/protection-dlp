from datetime import datetime, timedelta, timezone
import json
import os
import re
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from app.api import policy_engine as pe_api
from app.engines.detector import DetectionEngine, iban_mod97_check, luhn_check
from app.engines.policy_engine import (
    InMemoryPolicyRepository,
    PolicyEvaluator,
    evaluate_condition,
)

ALLOWED_LICENSES = {"MIT", "Apache-2.0", "clean-room"}
FORBIDDEN_TERMS = ("agpl", "cc-by-nd", "cc by-nd", "cc-by-sa", "cc by-sa", "wordfreq", "gpl")


class TestPhase2PolicyEngine(unittest.TestCase):
    def setUp(self):
        self.repo = InMemoryPolicyRepository()
        self.evaluator = PolicyEvaluator(self.repo)
        self.now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc)

    def test_crud_and_version_bump(self):
        created = self.repo.create_policy(
            rule_id="PE-001",
            name="Block Restricted USB",
            channel="usb",
            data_class="RESTRICTED",
            action="BLOCK",
            severity="HIGH",
            priority=10,
            changed_by="alice",
            change_reason="Initial baseline",
        )
        pid = created["policy_id"]
        self.assertEqual(created["action"], "BLOCK")

        updated = self.repo.update_policy(
            pid,
            updates={"action": "QUARANTINE", "severity": "CRITICAL", "priority": 5},
            changed_by="bob",
            change_reason="Escalate action",
        )
        self.assertIsNotNone(updated)
        self.assertEqual(updated["action"], "QUARANTINE")

        versions = self.repo.list_versions(pid)
        self.assertEqual(len(versions), 2)
        self.assertEqual(versions[0]["version_number"], 2)
        self.assertEqual(versions[0]["snapshot"]["action"], "QUARANTINE")
        self.assertEqual(versions[1]["version_number"], 1)
        self.assertEqual(versions[1]["snapshot"]["action"], "BLOCK")

        self.assertTrue(self.repo.delete_policy(pid))
        self.assertIsNone(self.repo.get_policy(pid))
        self.assertEqual(self.repo.list_versions(pid), [])

    def test_condition_operators(self):
        self.assertTrue(evaluate_condition("eq", "external", "EXTERNAL"))
        self.assertTrue(evaluate_condition("neq", "internal", "external"))
        self.assertTrue(evaluate_condition("contains", "gmail", "user@gmail.com"))
        self.assertTrue(evaluate_condition("not_contains", "corp.com", "user@gmail.com"))
        self.assertTrue(evaluate_condition("starts_with", "https://", "https://drive.google.com"))
        self.assertTrue(evaluate_condition("ends_with", ".csv", "export.csv"))
        self.assertTrue(evaluate_condition("in", "usb,cloud,email", "CLOUD"))
        self.assertTrue(evaluate_condition("not_in", "usb,print", "email"))
        self.assertTrue(evaluate_condition("gt", "50", 75))
        self.assertTrue(evaluate_condition("gte", "50", 50))
        self.assertTrue(evaluate_condition("lt", "50", 20))
        self.assertTrue(evaluate_condition("lte", "50", 50))
        self.assertTrue(evaluate_condition("regex", r"^proj-\d+$", "proj-42"))
        self.assertFalse(evaluate_condition("gt", "50", "not-a-number"))

    def test_condition_evaluation_and_priority_order(self):
        low_pri = self.repo.create_policy(
            rule_id="PE-LOW",
            name="Default Warn",
            channel="email",
            data_class="CONFIDENTIAL",
            action="WARN",
            severity="MEDIUM",
            priority=100,
        )
        high_pri = self.repo.create_policy(
            rule_id="PE-HIGH",
            name="Block High Risk External Email",
            channel="email",
            data_class="CONFIDENTIAL",
            action="BLOCK",
            severity="CRITICAL",
            priority=10,
        )
        self.repo.add_condition(
            high_pri["policy_id"], field_name="risk_score", operator="gte", expected_value="70"
        )
        self.repo.add_condition(
            high_pri["policy_id"],
            field_name="destination",
            operator="ends_with",
            expected_value="@gmail.com",
        )

        # Low risk -> skips PE-HIGH, matches PE-LOW
        d1 = self.evaluator.evaluate(
            {
                "principal": "alice@corp.com",
                "channel": "email",
                "data_class": "CONFIDENTIAL",
                "destination": "bob@gmail.com",
                "risk_score": 30,
            },
            now=self.now,
        )
        self.assertEqual(d1["rule_id"], low_pri["rule_id"])
        self.assertEqual(d1["action"], "WARN")

        # High risk external -> matches PE-HIGH first
        d2 = self.evaluator.evaluate(
            {
                "principal": "alice@corp.com",
                "channel": "email",
                "data_class": "CONFIDENTIAL",
                "destination": "bob@gmail.com",
                "risk_score": 85,
            },
            now=self.now,
        )
        self.assertEqual(d2["rule_id"], high_pri["rule_id"])
        self.assertEqual(d2["action"], "BLOCK")

    def test_exception_expiry_and_audit_log(self):
        p = self.repo.create_policy(
            rule_id="PE-EXC",
            name="Block USB Restricted",
            channel="usb",
            data_class="RESTRICTED",
            action="BLOCK",
            severity="HIGH",
            priority=1,
        )
        # Active exception (expires +1 day)
        self.repo.add_exception(
            p["policy_id"],
            principal="vip@corp.com",
            reason="Approved audit export",
            expires_at=self.now + timedelta(days=1),
            created_by="ciso",
        )
        # Expired exception (expired -1 hour)
        self.repo.add_exception(
            p["policy_id"],
            principal="old@corp.com",
            reason="Old window",
            expires_at=self.now - timedelta(hours=1),
            created_by="ciso",
        )

        active = self.evaluator.evaluate(
            {
                "principal": "vip@corp.com",
                "channel": "usb",
                "data_class": "RESTRICTED",
            },
            now=self.now,
        )
        self.assertEqual(active["outcome"], "EXEMPTED")
        self.assertEqual(active["action"], "ALLOW")

        expired = self.evaluator.evaluate(
            {
                "principal": "old@corp.com",
                "channel": "usb",
                "data_class": "RESTRICTED",
            },
            now=self.now,
        )
        self.assertEqual(expired["outcome"], "BLOCK")
        self.assertEqual(expired["action"], "BLOCK")

        logs = self.repo.list_audit_logs(limit=10, policy_id=p["policy_id"])
        self.assertEqual(len(logs), 2)
        self.assertEqual({l["outcome"] for l in logs}, {"EXEMPTED", "BLOCK"})

    def test_fastapi_router_handlers_offline(self):
        fresh_repo = InMemoryPolicyRepository()
        with patch("app.api.policy_engine.get_policy_repository", return_value=fresh_repo), patch(
            "app.api.policy_engine.get_policy_evaluator",
            return_value=PolicyEvaluator(fresh_repo),
        ):
            created = pe_api.create_policy(
                pe_api.PolicyCreateBody(
                    rule_id="API-001",
                    name="API Created Policy",
                    channel="genai",
                    data_class="RESTRICTED",
                    action="REDACT",
                    severity="HIGH",
                    priority=5,
                ),
                _="test-key",
            )
            self.assertEqual(created["rule_id"], "API-001")
            decision = pe_api.evaluate_policy(
                pe_api.EvaluateBody(
                    context={"channel": "genai", "data_class": "RESTRICTED", "principal": "dev@corp.com"}
                ),
                _="test-key",
            )
            self.assertEqual(decision["action"], "REDACT")
            logs = pe_api.list_policy_audit_log(limit=10, policy_id=None, _="test-key")
            self.assertEqual(len(logs), 1)


class TestPhase2RulebookAndValidators(unittest.TestCase):
    def setUp(self):
        self.rules_path = os.path.join(
            os.path.dirname(__file__), "app", "engines", "compliance_rules.json"
        )
        with open(self.rules_path, "r", encoding="utf-8") as f:
            self.rules = json.load(f)
        self.engine = DetectionEngine(strict_luhn=False)
        self.strict_engine = DetectionEngine(strict_luhn=True)

    def test_license_allowlist_and_attribution(self):
        for r in self.rules:
            lic = str(r.get("license", "")).strip()
            src = str(r.get("source", "")).strip()
            self.assertIn(lic, ALLOWED_LICENSES, f"Disallowed license {lic!r} on {r['name']}")
            self.assertTrue(src, f"Missing source attribution on {r['name']}")
            combined = f"{lic} {src}".lower()
            for bad in FORBIDDEN_TERMS:
                self.assertNotIn(bad, combined, f"Forbidden token {bad!r} on {r['name']}")

    def test_re2_compatibility_and_uniqueness(self):
        self.assertEqual(len(self.rules), len({r["name"] for r in self.rules}))
        self.assertEqual(len(self.rules), len({r["rule_id"] for r in self.rules}))
        self.assertEqual(len(self.rules), len({r["regex"] for r in self.rules}))
        for r in self.rules:
            rx = r["regex"]
            compiled = re.compile(rx, re.IGNORECASE)
            self.assertIsNone(compiled.search(""), f"{r['name']} matched empty string")
            for tok in ("(?=", "(?!", "(?<=", "(?<!"):
                self.assertNotIn(tok, rx, f"{r['name']} uses lookaround")
            self.assertIsNone(re.search(r"\\[1-9]", rx), f"{r['name']} uses backref")

    def test_benign_corpus_zero_false_positives(self):
        benign = [
            "hello",
            "2026-12-27",
            "Order 123 shipped",
            "abcdef12",
            "Invoice reference 1234567890 paid on time",
            "Quarterly planning deck version 2.4",
        ]
        for text in benign:
            findings = self.engine.scan_text(text)
            self.assertEqual(findings, [], f"Benign text {text!r} triggered {findings}")

    def test_phase2_true_positives(self):
        samples = {
            "SEC_GITHUB_FINE_GRAINED_PAT": "github_pat_" + ("A" * 22) + "_" + ("b" * 59),
            "SEC_OPENAI_API_KEY": "sk-proj-" + ("a1B2" * 10),
            "SEC_ANTHROPIC_API_KEY": "sk-ant-api03-" + ("X9y8" * 12),
            "SEC_DB_POSTGRES_URI": "postgresql://admin:s3cret@db.internal:5432/prod",
            "SEC_AGE_SECRET_KEY": "AGE-SECRET-KEY-1" + ("Q" * 58),
            "PII_AE_EMIRATES_ID": "784-1990-1234567-1",
            "PII_IN_GSTIN": "22AAAAA0000A1Z5",
            "PHI_US_NPI": "NPI: 1234567890",
            "PHI_UK_NHS": "NHS Number: 485 777 3456",
            "PII_PHONE_NUMBER": "Call +1-555-234-5678 today",
            "PII_SA_NID": "National ID: 1012345678",
            "PII_SA_CRN": "CRN: 4030123456",
            "PII_AU_TFN": "TFN: 123 456 789",
        }
        for expected, sample in samples.items():
            detectors = [f["detector"] for f in self.engine.scan_text(sample)]
            self.assertIn(expected, detectors, f"Expected {expected} on {sample!r}, got {detectors}")

    def test_luhn_and_iban_validators(self):
        self.assertTrue(luhn_check("4532015112830366"))
        self.assertFalse(luhn_check("4532123456789012"))
        self.assertTrue(iban_mod97_check("DE89 3704 0044 0532 0130 00"))
        self.assertFalse(iban_mod97_check("DE00 3704 0044 0532 0130 00"))

        # Fixture compatibility mode (strict_luhn=False) still catches non-Luhn legacy fixture
        self.assertIn(
            "PCI_CREDIT_CARD",
            [f["detector"] for f in self.engine.scan_text("CC: 4532-1234-5678-9012")],
        )
        # Strict mode rejects non-Luhn card and accepts valid Luhn card
        self.assertNotIn(
            "PCI_CREDIT_CARD",
            [f["detector"] for f in self.strict_engine.scan_text("CC: 4532-1234-5678-9012")],
        )
        self.assertIn(
            "PCI_CREDIT_CARD",
            [f["detector"] for f in self.strict_engine.scan_text("CC: 4532-0151-1283-0366")],
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
