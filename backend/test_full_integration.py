"""
End-to-End Real-Time Integration Verification Suite for AepttasShield DLP.
Tests:
  - Trend Micro DLP architecture features (proximity, threshold, AND/OR/EXCEPT templates,
    first-match vs MONITOR pass-through, cumulative drip-DLP tracking)
  - Full live handler chain across GenAI, Email, Cloud/CASB, Mobile, Discovery, OCR, Events,
    Policies Sync, Policy Engine, Compliance Bridge, UEBA Risk Engine, and Platform APIs
  - Bug regressions (EventType.PUBLIC_SHARE_REVOKED, Email STRIP_ATTACHMENTS persistence,
    UEBA field parity with frontend App.jsx, zero hardcoded mock endpoints/compliance cards)
"""

import base64
import os
import re
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from app.api import cloud, discovery, email, events, genai, mobile, ocr, platform, policies, policy_engine as pe_api, ueba
from app.api.events import DEFAULT_API_KEY, EVENT_STORE
from app.engines.compliance_bridge import _in_memory_compliance_repo, get_compliance_bridge
from app.engines.detector import DetectionEngine
from app.engines.policy_engine import (
    InMemoryPolicyRepository,
    PolicyEvaluator,
    _in_memory_repo,
    evaluate_template,
    seed_default_policies,
)
from app.models.event import EventType
from app.services.dlp_pipeline import reset_drip_tracker


def _run_coro(coro):
    try:
        coro.send(None)
    except StopIteration as exc:
        return exc.value
    raise RuntimeError("Unexpected await inside offline integration test")


class TestFullIntegration(unittest.TestCase):
    def setUp(self):
        EVENT_STORE.clear()
        reset_drip_tracker()
        _in_memory_repo.audit_logs.clear()
        _in_memory_compliance_repo.assessments.clear()
        _in_memory_compliance_repo.evidence.clear()
        _in_memory_compliance_repo.audit_history.clear()

    def test_trend_micro_proximity_and_threshold(self):
        eng = DetectionEngine(strict_luhn=False)
        eng.detectors["TM_TEST_PROX"] = {
            "regex": re.compile(r"\b\d{6}\b"),
            "frameworks": ["PCI-DSS"],
            "data_class": eng.detectors["PCI_CREDIT_CARD"]["data_class"],
            "rule_id": "TM-001",
            "keywords": ["pin"],
            "validator": None,
            "proximity_window": 20,
            "min_match_count": 2,
        }
        # Keyword too far away -> should NOT match
        far_text = "pin note: " + ("x" * 60) + " 123456 654321"
        self.assertNotIn("TM_TEST_PROX", [f["detector"] for f in eng.scan_text(far_text)])

        # Only 1 match near keyword (< threshold 2) -> should NOT match
        one_match = "pin 123456"
        self.assertNotIn("TM_TEST_PROX", [f["detector"] for f in eng.scan_text(one_match)])

        # 2 matches within proximity window -> MUST match
        two_near = "user pin 123456 backup pin 654321"
        hits = [f for f in eng.scan_text(two_near) if f["detector"] == "TM_TEST_PROX"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["match_count"], 2)

    def test_trend_micro_templates_and_first_match_monitor_passthrough(self):
        findings = [
            {"detector": "PII_US_SSN", "rule_id": "PII-103", "match_count": 2},
            {"detector": "PCI_CREDIT_CARD", "rule_id": "PCI-001", "match_count": 1},
        ]
        # AND + threshold
        t1 = evaluate_template(findings, all_of=["PII_US_SSN", "PCI_CREDIT_CARD"], min_total_matches=3)
        self.assertTrue(t1["matched"])
        # EXCEPT blocks match
        t2 = evaluate_template(findings, all_of=["PII_US_SSN"], none_of=["PCI_CREDIT_CARD"])
        self.assertFalse(t2["matched"])
        # OR passes
        t3 = evaluate_template(findings, any_of=["MISSING", "PCI_CREDIT_CARD"])
        self.assertTrue(t3["matched"])

        # Priority first-match: MONITOR logs and continues to BLOCK
        repo = InMemoryPolicyRepository()
        repo.create_policy(
            rule_id="TM-MON", name="Monitor First", channel="usb", data_class="RESTRICTED",
            action="MONITOR", severity="LOW", priority=1,
        )
        repo.create_policy(
            rule_id="TM-BLK", name="Block After Monitor", channel="usb", data_class="RESTRICTED",
            action="BLOCK", severity="CRITICAL", priority=5,
        )
        ev = PolicyEvaluator(repo)
        dec = ev.evaluate({"principal": "alice", "channel": "usb", "data_class": "RESTRICTED"})
        self.assertEqual(dec["action"], "BLOCK")
        self.assertEqual(dec["preceding_monitor_hits"], ["TM-MON"])
        self.assertEqual(len(repo.list_audit_logs()), 2)

    def test_public_share_revoked_event_type_exists(self):
        self.assertEqual(EventType.PUBLIC_SHARE_REVOKED.value, "PUBLIC_SHARE_REVOKED")

    def test_end_to_end_all_modules_connected_to_policy_compliance_and_ueba(self):
        with patch("app.api.policies.db_enabled", return_value=False), patch(
            "app.engines.policy_engine.db_enabled", return_value=False
        ), patch("app.engines.compliance_bridge.db_enabled", return_value=False), patch(
            "app.api.platform.db_enabled", return_value=False
        ), patch("app.db.persistence.db_enabled", return_value=False):
            # 1. Policy Sync emits Trend Micro fields
            sync = _run_coro(policies.sync_policies(api_key=DEFAULT_API_KEY)).model_dump()
            self.assertEqual(sync["source"], "json_fallback")
            self.assertEqual(len(sync["rules"]), 213)
            self.assertIn("regex_pattern", sync["rules"][0])
            self.assertIn("keywords", sync["rules"][0])
            self.assertIn("min_match_count", sync["rules"][0])

            # 2. GenAI prompt redaction triggers policy_engine + compliance evidence
            g_res = _run_coro(
                genai.evaluate_prompt(
                    genai.PromptRequest(
                        user_id="birunda@aepttas.com",
                        application="Chrome",
                        destination_ai="ChatGPT",
                        prompt_text="Summarize SSN 987-65-4321 and key AKIAIOSFODNN7EXAMPLE",
                    ),
                    api_key=DEFAULT_API_KEY,
                )
            )
            self.assertEqual(g_res.action, "REDACT")
            self.assertIn("[REDACTED_", g_res.scrubbed_prompt)

            # 3. Email STRIP_ATTACHMENTS persists event and updates compliance
            with patch("app.api.email.safe_save_email_eval") as mock_email_save:
                e_res = _run_coro(
                    email.evaluate_email(
                        email.EmailEvaluationRequest(
                            sender="birunda@aepttas.com",
                            recipients=["external@gmail.com"],
                            subject="Report",
                            body_text="Hello, please see attachment.",
                            attachment_texts=["SSN 987-65-4321"],
                        ),
                        api_key=DEFAULT_API_KEY,
                    )
                )
                self.assertEqual(e_res.action, "STRIP_ATTACHMENTS")
                self.assertEqual(e_res.stripped_attachments, [0])
                mock_email_save.assert_called_once()

            # 4. Cloud upload blocked
            c_res = _run_coro(
                cloud.evaluate_upload(
                    cloud.CloudUploadRequest(
                        user_id="birunda@aepttas.com",
                        destination_url="https://untrusted.example/upload",
                        file_name="export.csv",
                        extracted_text="SSN 987-65-4321",
                    ),
                    api_key=DEFAULT_API_KEY,
                )
            )
            self.assertEqual(c_res.action, "BLOCK")

            # 5. Discovery scan
            d_res = _run_coro(
                discovery.evaluate_file(
                    discovery.DiscoveryScanRequest(
                        host_id="WIN-BIRUNDA",
                        scan_target="LOCAL_DISK",
                        file_path="C:\\Docs\\hr.csv",
                        extracted_text="SSN 987-65-4321",
                    ),
                    api_key=DEFAULT_API_KEY,
                )
            )
            self.assertTrue(d_res.is_sensitive)

            # 6. OCR scan
            b64 = base64.b64encode(b"PAN: ABCDE1234F").decode("ascii")
            o_res = _run_coro(
                ocr.process_image(
                    ocr.OcrProcessRequest(
                        user_id="birunda@aepttas.com",
                        image_name="id.png",
                        base64_image=b64,
                    ),
                    api_key=DEFAULT_API_KEY,
                )
            )
            self.assertEqual(o_res.action, "BLOCK")

            # 7. Verify Mobile API (with managed app configured)
            with patch.object(mobile.config, "managed_apps", ["CorpMail"]):
                m_res = _run_coro(
                    mobile.evaluate_event(
                        mobile.MobileEventRequest(
                            device_id="pixel-01",
                            event_type="CLIPBOARD",
                            app_source="CorpMail",
                            app_destination="WhatsApp",
                            extracted_text="SSN 987-65-4321",
                        ),
                        api_key=DEFAULT_API_KEY,
                    )
                )
                self.assertEqual(m_res.action, "BLOCK")

            # 8. Verify policy_engine audit log & compliance evidence auto-populated
            pe_logs = pe_api.list_policy_audit_log(limit=50, policy_id=None, _=DEFAULT_API_KEY)
            self.assertGreaterEqual(len(pe_logs), 6)

            comp_summary = platform.get_compliance_summary(_=DEFAULT_API_KEY)
            self.assertEqual(len(comp_summary), 7)
            total_evidence = sum(fw["evidence_count"] for fw in comp_summary)
            self.assertGreater(total_evidence, 0)

            comp_hist = platform.list_compliance_audit_history(limit=50, _=DEFAULT_API_KEY)
            self.assertGreaterEqual(len(comp_hist), 6)

            # 9. Verify UEBA returns frontend-compatible fields
            risk_resp = _run_coro(ueba.get_risk_scores(api_key=DEFAULT_API_KEY))
            self.assertGreater(len(risk_resp.risk_scores), 0)
            row = risk_resp.risk_scores[0]
            for key in ("user_id", "risk_score", "risk_level", "total_incidents", "after_hours_events", "chaining_detected"):
                self.assertIn(key, row)

            # 10. Verify integrations endpoint reports honest status (no fake Neon CONNECTED)
            intgs = platform.list_integrations(_=DEFAULT_API_KEY)
            neon = [i for i in intgs if "Neon" in i["name"]][0]
            self.assertEqual(neon["status"], "DISCONNECTED")

            # 11. Verify baseline policies are idempotent
            self.assertEqual(seed_default_policies(_in_memory_repo), 0)

    def test_frontend_wired_without_mock_data(self):
        app_jsx_path = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "frontend", "src", "App.jsx")
        )
        with open(app_jsx_path, "r", encoding="utf-8") as f:
            src = f.read()

        # Verify real API wiring exists
        for endpoint in (
            "/policy-engine/policies",
            "/policy-engine/audit-log",
            "/compliance/summary",
            "/compliance/audit-history",
            "/agents",
            "/integrations",
            "/classifications",
        ):
            self.assertIn(endpoint, src, f"Missing live endpoint {endpoint} in App.jsx")

        # Verify removed mocks / bugs do NOT reappear
        for banned in (
            "Local-Windows-Agent",
            "YES (3 AM)",
            "C:\\\\Finance\\\\Q4.xlsx",
            "rules: 12",
            "http://127.0.0.1:8000/health",
        ):
            self.assertNotIn(banned, src, f"Mock/bug string {banned!r} still present in App.jsx")


if __name__ == "__main__":
    unittest.main(verbosity=2)
