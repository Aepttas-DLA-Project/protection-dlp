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

def luhn_check(candidate: str) -> bool:
    digits = [int(c) for c in candidate if c.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    total = 0
    for idx, digit in enumerate(reversed(digits)):
        if idx % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def iban_mod97_check(candidate: str) -> bool:
    cleaned = re.sub(r"[^A-Za-z0-9]", "", candidate).upper()
    # Strip optional leading "IBAN" context word if included in match
    if cleaned.startswith("IBAN"):
        cleaned = cleaned[4:]
    if len(cleaned) < 15 or len(cleaned) > 34:
        return False
    if not (cleaned[:2].isalpha() and cleaned[2:4].isdigit()):
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    numeric = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    try:
        return int(numeric) % 97 == 1
    except ValueError:
        return False


VALIDATORS = {
    "luhn": luhn_check,
    "iban_mod97": iban_mod97_check,
}


class DetectionEngine:
    """
    Core engine for detecting sensitive data across the enterprise modules.
    Supports DPDP, GDPR, PCI-DSS, and Security rule packs.
    """
    
    def __init__(self, strict_luhn: bool | None = None):
        self.detectors = {}
        if strict_luhn is None:
            self.strict_luhn = os.getenv("STRICT_LUHN", "false").strip().lower() in ("1", "true", "yes")
        else:
            self.strict_luhn = strict_luhn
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
                        "rule_id": r["rule_id"],
                        "keywords": [k.lower() for k in r.get("keywords", [])],
                        "validator": r.get("validator"),
                        "proximity_window": r.get("proximity_window"),
                        "min_match_count": int(r.get("min_match_count") or 1),
                        "license": r.get("license", "MIT"),
                        "source": r.get("source", "aepttasshield-clean-room"),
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

        # 2. Deterministic Rule Matching (Trend Micro-style keyword pre-filter + proximity + threshold + validators)
        text_lower = text.lower()
        for detector_name, rule_data in self.detectors.items():
            keywords = rule_data.get("keywords")
            if keywords and not any(kw in text_lower for kw in keywords):
                continue

            prox_window = rule_data.get("proximity_window")
            min_matches = int(rule_data.get("min_match_count") or 1)
            validator_name = rule_data.get("validator")

            raw_matches: List[str] = []
            for m in rule_data["regex"].finditer(text):
                matched_str = m.group(0)
                if prox_window and keywords:
                    start = max(0, m.start() - int(prox_window))
                    end = min(len(text_lower), m.end() + int(prox_window))
                    window_slice = text_lower[start:end]
                    if not any(kw in window_slice for kw in keywords):
                        continue
                if validator_name in VALIDATORS and (
                    validator_name != "luhn" or self.strict_luhn
                ):
                    if not VALIDATORS[validator_name](matched_str):
                        continue
                raw_matches.append(matched_str)

            if len(raw_matches) < min_matches:
                continue

            unique_matches = list(dict.fromkeys(raw_matches))
            findings.append({
                "detector": detector_name,
                "rule_id": rule_data["rule_id"],
                "frameworks_violated": rule_data["frameworks"],
                "data_class": rule_data["data_class"].value,
                "match_count": len(raw_matches),
                "unique_match_count": len(unique_matches),
                "soc_evidence_preview": unique_matches[0][:10] + "..." if isinstance(unique_matches[0], str) else "Redacted",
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
        scrubbed_lower = scrubbed_text.lower()
        for detector_name, rule_data in self.detectors.items():
            keywords = rule_data.get("keywords")
            if keywords and not any(kw in scrubbed_lower for kw in keywords):
                continue
            # Replace all matches with the detector name
            scrubbed_text = rule_data["regex"].sub(f"[REDACTED_{detector_name}]", scrubbed_text)
            
        # 3. If Gemini flagged it contextually but we couldn't scrub it deterministically,
        # we might just return the whole thing as blocked, but let's just return scrubbed_text.
            
        return scrubbed_text, findings

engine = DetectionEngine()
