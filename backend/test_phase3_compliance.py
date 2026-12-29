import json
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

import seed_compliance
from app.api import platform as platform_api
from app.engines.compliance_bridge import (
    ComplianceEvidenceBridge,
    InMemoryComplianceRepository,
)
from app.engines.detector import DetectionEngine
from app.engines.policy_engine import InMemoryPolicyRepository, PolicyEvaluator

ALLOWED_LICENSES = {"MIT", "Apache-2.0", "clean-room"}
FORBIDDEN_TERMS = ("agpl", "cc-by-nd", "cc by-nd", "cc-by-sa", "cc by-sa", "wordfreq", "gpl")


class TestPhase3Compliance(unittest.TestCase):
    def setUp(self):
        self.comp_repo = InMemoryComplianceRepository()
        self.bridge = ComplianceEvidenceBridge(self.comp_repo)
        self.pe_repo = InMemoryPolicyRepository()
        self.evaluator = PolicyEvaluator(self.pe_repo)
        self.engine = DetectionEngine(strict_luhn=False)

    def test_idempotent_seeding(self):
        first = seed_compliance.seed_repository(self.comp_repo)
        self.assertEqual(first["frameworks_total"], 7)
        self.assertEqual(first["frameworks_created"], 7)
        self.assertEqual(first["controls_total"], 60)
        self.assertEqual(first["controls_created"], 60)

        second = seed_compliance.seed_repository(self.comp_repo)
        self.assertEqual(second["frameworks_created"], 0)
        self.assertEqual(second["controls_created"], 0)
        self.assertEqual(len(self.comp_repo.list_frameworks()), 7)
        self.assertEqual(len(self.comp_repo.list_controls()), 60)

    def test_sql_seed_file_is_idempotent_and_clean(self):
        sql_path = os.path.join(
            os.path.dirname(__file__), "..", "database", "04_seed_compliance_controls.sql"
        )
        with open(sql_path, "r", encoding="utf-8") as f:
            sql = f.read()
        self.assertEqual(sql.count("INSERT INTO public.compliance_frameworks"), 7)
        self.assertEqual(sql.count("INSERT INTO public.compliance_controls"), 60)
        self.assertEqual(sql.count("ON CONFLICT (framework_id, control_code) DO NOTHING"), 60)
        self.assertEqual(
            sql.count("WHERE NOT EXISTS (SELECT 1 FROM public.compliance_frameworks"), 7
        )

    def test_license_allowlist_and_rule_coverage(self):
        catalog = seed_compliance.build_catalog()
        for fw in catalog["frameworks"]:
            self.assertIn(fw["license"], ALLOWED_LICENSES)
            self.assertTrue(fw["source"])
            combined = f"{fw['license']} {fw['source']}".lower()
            for bad in FORBIDDEN_TERMS:
                self.assertNotIn(bad, combined)
        for ctrl in catalog["controls"]:
            self.assertIn(ctrl["license"], ALLOWED_LICENSES)
            self.assertTrue(ctrl["source"])
            combined = f"{ctrl['license']} {ctrl['source']}".lower()
            for bad in FORBIDDEN_TERMS:
                self.assertNotIn(bad, combined)
            # Ensure paraphrased metadata stays concise (no verbatim multi-paragraph prose)
            self.assertLessEqual(len(ctrl["description"]), 200)

        coverage = seed_compliance.compute_rule_coverage()
        self.assertEqual(coverage["total_rules"], 213)
        self.assertEqual(coverage["mapped_rules"], 213)
        self.assertEqual(coverage["unmapped_rules"], 0)
        self.assertEqual(coverage["coverage_pct"], 100.0)

    def test_end_to_end_dlp_to_compliance_evidence_flow(self):
        seed_compliance.seed_repository(self.comp_repo)

        # Create a blocking policy for restricted GenAI prompts
        self.pe_repo.create_policy(
            rule_id="PE-GENAI-01",
            name="Block Restricted GenAI Secrets",
            channel="genai",
            data_class="RESTRICTED",
            action="BLOCK",
            severity="CRITICAL",
            priority=1,
        )

        # 1. DLP Detection hit (AWS Access Key -> ISO 27001, SOC2)
        findings = self.engine.scan_text("AKIAIOSFODNN7EXAMPLE")
        self.assertTrue(any(f["detector"] == "SEC_AWS_ACCESS_KEY" for f in findings))

        # 2. Policy Engine evaluation -> policy_audit_log
        decision = self.evaluator.evaluate(
            {
                "principal": "alice@corp.com",
                "channel": "genai",
                "data_class": "RESTRICTED",
                "destination": "chatgpt.com",
            }
        )
        self.assertEqual(decision["action"], "BLOCK")
        self.assertEqual(len(self.pe_repo.list_audit_logs()), 1)

        # 3. Compliance bridge -> assessments + evidence + audit_history
        res = self.bridge.record_policy_event(
            decision=decision,
            findings=findings,
            actor="alice@corp.com",
        )
        self.assertEqual(res["result"], "PASS")
        self.assertEqual(res["frameworks_affected"], ["ISO 27001", "NIST CSF", "SOC 2"])
        # ISO 27001 (9) + NIST CSF (10) + SOC 2 (8) = 27 controls matched
        self.assertEqual(res["controls_matched"], 27)
        self.assertEqual(res["evidence_created"], 27)
        self.assertEqual(res["audit_entries_created"], 1)

        summary = {row["name"]: row for row in self.bridge.get_framework_summary()}
        self.assertEqual(summary["ISO 27001"]["assessments"]["PASS"], 9)
        self.assertEqual(summary["SOC 2"]["assessments"]["PASS"], 8)
        self.assertEqual(summary["NIST CSF"]["assessments"]["PASS"], 10)
        self.assertEqual(summary["DPDP Act"]["assessments"]["NOT_ASSESSED"], 8)

    def test_platform_compliance_routes_offline(self):
        seed_compliance.seed_repository(self.comp_repo)
        with patch(
            "app.api.platform.get_compliance_repository", return_value=self.comp_repo
        ), patch(
            "app.api.platform.get_compliance_bridge", return_value=self.bridge
        ):
            rule = platform_api.upsert_compliance_rule(
                platform_api.ComplianceRuleBody(
                    rule_id="DPDP-RULE-01",
                    name="Aadhaar Detection",
                    framework="DPDP",
                    data_class="RESTRICTED",
                ),
                _="test-key",
            )
            self.assertEqual(rule["rule_id"], "DPDP-RULE-01")
            rules = platform_api.list_compliance_rules(framework="DPDP", _="test-key")
            self.assertEqual(len(rules), 1)

            ingest = platform_api.ingest_compliance_evidence(
                platform_api.ComplianceEvidenceIngestBody(
                    decision={
                        "rule_id": "PE-01",
                        "action": "REDACT",
                        "outcome": "REDACT",
                        "explanation": "Redacted PII",
                    },
                    findings=[
                        {
                            "detector": "PII_IN_PAN",
                            "rule_id": "PII-105",
                            "frameworks_violated": ["DPDP"],
                        }
                    ],
                    actor="bob@corp.com",
                ),
                _="test-key",
            )
            self.assertEqual(ingest["result"], "PASS")
            history = platform_api.list_compliance_audit_history(limit=10, _="test-key")
            self.assertEqual(len(history), 1)
            summary = platform_api.get_compliance_summary(_="test-key")
            self.assertEqual(len(summary), 7)


if __name__ == "__main__":
    unittest.main(verbosity=2)
