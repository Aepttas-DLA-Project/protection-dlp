import re
import os
import json
from typing import List, Dict
from dotenv import load_dotenv
from app.models.event import DataClass

try:
    import google.generativeai as genai
    GEMINI_AVAILABLE = True
except ImportError:
    GEMINI_AVAILABLE = False

load_dotenv()

class DetectionEngine:
    """
    Core engine for detecting sensitive data across the enterprise modules.
    Supports DPDP, GDPR, PCI-DSS, and Security rule packs.
    """
    
    def __init__(self):
        self.detectors = {}
        rules_path = os.path.join(os.path.dirname(__file__), "compliance_rules.json")
        try:
            with open(rules_path, "r") as f:
                raw_rules = json.load(f)
                for r in raw_rules:
                    # Convert string data_class back to Enum for consistency
                    data_class_val = getattr(DataClass, r["data_class"])
                    self.detectors[r["name"]] = {
                        "regex": re.compile(r["regex"], re.IGNORECASE),
                        "frameworks": r["frameworks"],
                        "data_class": data_class_val,
                        "rule_id": r["rule_id"]
                    }
            print(f"[\033[92mDetectionEngine\033[0m] Loaded {len(self.detectors)} compliance templates (DPDP/GDPR/HIPAA/PCI-DSS)")
        except Exception as e:
            print(f"[\033[91mDetectionEngine\033[0m] Error loading compliance rules: {e}")
        
        self.gemini_configured = False
        api_key = os.getenv("GEMINI_API_KEY")
        if GEMINI_AVAILABLE and api_key:
            genai.configure(api_key=api_key)
            for model_name in ['gemini-2.0-flash', 'gemini-1.5-flash-latest', 'gemini-1.5-flash']:
                try:
                    self.model = genai.GenerativeModel(model_name)
                    self.gemini_configured = True
                    print(f"[\033[92mDetectionEngine\033[0m] Gemini LLM Integration ({model_name}): ACTIVE")
                    break
                except Exception:
                    continue

    def scan_text(self, text: str) -> List[Dict]:
        """
        Scans a block of text and returns a list of SIEM-compliant finding objects.
        """
        findings = []
        if not text:
            return findings

        # 1. Exact Data Match (EDM) - O(1) Hash Lookup
        from app.engines.edm import edm_engine
        edm_findings = edm_engine.find_matches(text)
        if edm_findings:
            findings.extend(edm_findings)

        # 2. Deterministic Rule Matching (Fast Regex)
        for detector_name, rule_data in self.detectors.items():
            matches = rule_data["regex"].findall(text)
            if matches:
                unique_matches = list(set(matches))
                findings.append({
                    "detector": detector_name,
                    "rule_id": rule_data["rule_id"],
                    "frameworks_violated": rule_data["frameworks"],
                    "data_class": rule_data["data_class"].value,
                    "match_count": len(unique_matches),
                    "soc_evidence_preview": unique_matches[0][:10] + "..." if isinstance(unique_matches[0], str) else "Redacted"
                })

        # 2. AI Context Classification (Gemini)
        if self.gemini_configured and not findings:
            try:
                prompt = f"""
                You are a strict Enterprise DLP system mapped to DPDP, GDPR, HIPAA, and PCI-DSS. 
                Analyze the following text and determine if it contains ANY sensitive information.
                Respond ONLY with a valid JSON object matching this schema:
                {{"is_sensitive": boolean, "data_class": "PUBLIC|INTERNAL|CONFIDENTIAL|RESTRICTED|CRITICAL", "frameworks": ["list of strings"], "rule_id": "AI-001", "reason": "short explanation"}}
                
                Text to analyze:
                '{text}'
                """
                response = self.model.generate_content(prompt)
                result_text = response.text.replace('```json', '').replace('```', '').strip()
                result = json.loads(result_text)
                
                if result.get("is_sensitive"):
                    findings.append({
                        "detector": "GEMINI_AI_CLASSIFIER",
                        "rule_id": result.get("rule_id", "AI-001"),
                        "frameworks_violated": result.get("frameworks", ["AI Governance"]),
                        "data_class": result.get("data_class", DataClass.CONFIDENTIAL.value),
                        "match_count": 1,
                        "soc_evidence_preview": result.get("reason", "Sensitive contextual data detected by AI.")
                    })
            except Exception as e:
                print(f"[\033[91mDetectionEngine\033[0m] Gemini API Error: {e}")

        return findings

    def redact_text(self, text: str) -> tuple[str, List[Dict]]:
        """
        Scans and automatically redacts sensitive substrings, returning the scrubbed text and the findings.
        """
        findings = self.scan_text(text)
        scrubbed_text = text
        
        if not findings:
            return scrubbed_text, findings
            
        # 1. EDM Redaction
        from app.engines.edm import edm_engine
        if edm_engine.exact_hashes:
            words = re.findall(r'[a-zA-Z0-9]+', text.lower())
            max_window = 4
            
            # Simple string replacement for exact matches
            # A more robust implementation would use token indices
            for window_size in range(1, max_window + 1):
                for i in range(len(words) - window_size + 1):
                    window_tokens = words[i:i + window_size]
                    combined = "".join(window_tokens)
                    if len(combined) > 4 and edm_engine._hash(combined) in edm_engine.exact_hashes:
                        match_phrase = " ".join(window_tokens)
                        # Case insensitive replacement
                        pattern = re.compile(re.escape(match_phrase), re.IGNORECASE)
                        scrubbed_text = pattern.sub(f"[REDACTED_EDM]", scrubbed_text)

        # 2. Regex Redaction
        for detector_name, rule_data in self.detectors.items():
            # Replace all matches with the detector name
            scrubbed_text = rule_data["regex"].sub(f"[REDACTED_{detector_name}]", scrubbed_text)
            
        # 3. If Gemini flagged it contextually but we couldn't scrub it deterministically,
        # we might just return the whole thing as blocked, but let's just return scrubbed_text.
            
        return scrubbed_text, findings

engine = DetectionEngine()
