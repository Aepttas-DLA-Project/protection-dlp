import json
import os

# Data Classes
RESTRICTED = "RESTRICTED"
CRITICAL = "CRITICAL"
CONFIDENTIAL = "CONFIDENTIAL"
INTERNAL = "INTERNAL"
PUBLIC = "PUBLIC"

rules = []
rule_counter = 1

def add_rule(name, regex, frameworks, data_class, prefix="DLP"):
    global rule_counter
    rule_id = f"{prefix}-{str(rule_counter).zfill(3)}"
    rules.append({
        "name": name,
        "regex": regex,
        "frameworks": frameworks,
        "data_class": data_class,
        "rule_id": rule_id
    })
    rule_counter += 1

# --- FINANCIAL (PCI-DSS, SOX, GLBA) ---
# 1-20: Basic Financials
add_rule("PCI_CREDIT_CARD", r"\b(?:\d[ -]*?){13,16}\b", ["PCI-DSS", "GLBA", "SAMA"], RESTRICTED, "PCI")
add_rule("PCI_CVV", r"\b\d{3,4}\b", ["PCI-DSS", "SAMA"], CRITICAL, "PCI")
add_rule("FIN_ABA_ROUTING", r"\b(0[0-9]|1[0-2]|2[1-9]|3[0-2]|6[1-9]|7[0-2]|80)\d{7}\b", ["SOX", "GLBA"], RESTRICTED, "FIN")
add_rule("FIN_SWIFT_BIC", r"\b[A-Z]{6}[A-Z0-9]{2}([A-Z0-9]{3})?\b", ["SOX", "AML"], CONFIDENTIAL, "FIN")
add_rule("FIN_UK_SORT_CODE", r"\b\d{2}[- ]?\d{2}[- ]?\d{2}\b", ["SOX", "GDPR"], CONFIDENTIAL, "FIN")
add_rule("FIN_CRYPTO_BTC", r"\b([13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[ac-hj-np-z02-9]{11,71})\b", ["AML"], CONFIDENTIAL, "FIN")
add_rule("FIN_CRYPTO_ETH", r"\b0x[a-fA-F0-9]{40}\b", ["AML"], CONFIDENTIAL, "FIN")
add_rule("FIN_CARD_TRACK_DATA", r"%B[0-9]{13,19}\^[a-zA-Z0-9/ ]+\^[0-9]{4}[0-9]{3}[a-zA-Z0-9]*\?", ["PCI-DSS"], CRITICAL, "PCI")

# 21-70: EU & Global IBANs (Simplified Regexes for generation purposes)
iban_countries = [
    "AL", "AD", "AT", "AZ", "BH", "BY", "BE", "BA", "BR", "BG", 
    "CR", "HR", "CY", "CZ", "DK", "DO", "SV", "EE", "FO", "FI", 
    "FR", "GE", "DE", "GI", "GR", "GL", "GT", "HU", "IS", "IQ", 
    "IE", "IL", "IT", "KZ", "XK", "KW", "LV", "LB", "LI", "LT", 
    "LU", "MK", "MT", "MR", "MU", "MD", "MC", "ME", "NL", "NO",
    "PK", "PS", "PL", "PT", "QA", "RO", "SM", "ST", "SA", "RS", 
    "SC", "SK", "SI", "ES", "SE", "CH", "TL", "TN", "TR", "AE", 
    "GB", "VA", "VG"
]
for country in iban_countries:
    frameworks = ["GDPR", "SOX"]
    if country == "SA":
        frameworks.extend(["SAMA", "PDPL"])
    add_rule(f"FIN_IBAN_{country}", f"\\b{country}\\d{{2}}[ ]?\\w{{4}}[ ]?\\w{{4}}[ ]?\\w{{4}}[ ]?\\w{{4}}[ ]?\\w{{0,4}}\\b", frameworks, CONFIDENTIAL, "FIN")

# --- HEALTHCARE (HIPAA, HITECH) ---
# 71-100: Healthcare Identifiers
add_rule("PHI_MEDICARE", r"\b\d{3}-\d{2}-\d{4}-[A-Z]\b", ["HIPAA", "HITECH"], RESTRICTED, "PHI")
add_rule("PHI_ICD10", r"\b[A-TV-Z][0-9][0-9AB]\.?[0-9A-TV-Z]{0,4}\b", ["HIPAA"], CONFIDENTIAL, "PHI")
add_rule("PHI_US_NPI", r"\b\d{10}\b", ["HIPAA"], CONFIDENTIAL, "PHI")
add_rule("PHI_US_DEA", r"\b[a-zA-Z]{2}[0-9]{7}\b", ["HIPAA"], RESTRICTED, "PHI")
add_rule("PHI_UK_NHS", r"\b\d{3}[ -]?\d{3}[ -]?\d{4}\b", ["HIPAA", "GDPR"], RESTRICTED, "PHI")
add_rule("PHI_BLOOD_TYPE", r"\b(A|B|AB|O)[+-]\b", ["HIPAA"], CONFIDENTIAL, "PHI")
for medical_term in ["cancer", "diabetes", "hiv", "hiv+", "aids", "pregnancy", "abortion", "syphilis", "chemotherapy", "psychiatric"]:
    add_rule(f"PHI_TERM_{medical_term.upper()}", f"\\b{medical_term}\\b", ["HIPAA"], CONFIDENTIAL, "PHI")

# --- PII (GDPR, DPDP, CCPA, PIPL) ---
# 101-130: Personal Identifiers
# 101-130: Personal Identifiers
add_rule("PII_EMAIL", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,7}\b", ["DPDP", "GDPR", "CCPA", "PDPL"], CONFIDENTIAL, "PII")
add_rule("PII_PHONE_NUMBER", r"\b(?:\+?(\d{1,3}))?[-. (]*(\d{3})[-. )]*(\d{3})[-. ]*(\d{4})(?: *x(\d+))?\b", ["DPDP", "GDPR", "CCPA", "PDPL"], CONFIDENTIAL, "PII")
add_rule("PII_SA_NID", r"\b[12]\d{9}\b", ["PDPL"], RESTRICTED, "PII")
add_rule("PII_SA_MOBILE", r"\b(?:\+?966|0)?5\d{8}\b", ["PDPL"], CONFIDENTIAL, "PII")
add_rule("PII_SA_CRN", r"\b[12457]\d{9}\b", ["PDPL", "SAMA"], RESTRICTED, "PII")
add_rule("PII_US_SSN", r"\b\d{3}-\d{2}-\d{4}\b", ["GDPR", "CCPA", "HIPAA"], RESTRICTED, "PII")
add_rule("PII_UK_NINO", r"\b[A-CEGHJ-PR-TW-Z]{1}[A-CEGHJ-NPR-TW-Z]{1}[0-9]{6}[A-D]{1}\b", ["GDPR"], RESTRICTED, "PII")
add_rule("PII_IN_AADHAAR", r"\b\d{4}\s?\d{4}\s?\d{4}\b", ["DPDP"], RESTRICTED, "PII")
add_rule("PII_IN_PAN", r"\b[A-Z]{5}[0-9]{4}[A-Z]{1}\b", ["DPDP"], RESTRICTED, "PII")
add_rule("PII_AU_TFN", r"\b\d{8,9}\b", ["GDPR"], RESTRICTED, "PII")
add_rule("PII_FR_NIR", r"\b[12]\s?\d{2}\s?(0[1-9]|1[0-2])\s?(2[A-B]|[0-9]{2})\s?\d{3}\s?\d{3}\s?\d{2}\b", ["GDPR"], RESTRICTED, "PII")
add_rule("PII_IT_CODICE_FISCALE", r"\b[A-Z]{6}\d{2}[A-Z]\d{2}[A-Z]\d{3}[A-Z]\b", ["GDPR"], RESTRICTED, "PII")
add_rule("PII_CA_SIN", r"\b\d{3}-\d{3}-\d{3}\b", ["CCPA", "GDPR"], RESTRICTED, "PII")
add_rule("PII_ES_DNI", r"\b\d{8}[A-HJ-NP-TV-Z]\b", ["GDPR"], RESTRICTED, "PII")

# Adding 20 random countries Passports
passports = ["US", "UK", "CA", "AU", "DE", "FR", "IT", "ES", "IN", "CN", "JP", "BR", "ZA", "MX", "RU", "KR", "NL", "SE", "CH", "SG"]
for idx, p in enumerate(passports):
    add_rule(f"PII_{p}_PASSPORT", r"\b[A-Z0-9]{7,9}\b", ["GDPR", "DPDP", "CCPA"], RESTRICTED, "PII")

# --- SECURITY & IP (ISO 27001, SOC2, SEC) ---
# 131-150+: Credentials and Secrets
add_rule("SEC_AWS_ACCESS_KEY", r"\bAKIA[0-9A-Z]{16}\b", ["ISO 27001", "SOC2"], CRITICAL, "SEC")
add_rule("SEC_AWS_SECRET_KEY", r"\b(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])\b", ["ISO 27001", "SOC2"], CRITICAL, "SEC")
add_rule("SEC_GCP_API_KEY", r"\bAIza[a-zA-Z0-9_-]{35}\b", ["ISO 27001", "SOC2"], CRITICAL, "SEC")
add_rule("SEC_AZURE_SAS", r"\bsig=[a-zA-Z0-9%+\/]{43,}\b", ["ISO 27001"], CRITICAL, "SEC")
add_rule("SEC_GITHUB_TOKEN", r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36}\b", ["ISO 27001"], CRITICAL, "SEC")
add_rule("SEC_SLACK_TOKEN", r"\bxox[baprs]-[0-9]{12}-[0-9]{12}-[a-zA-Z0-9]{24}\b", ["ISO 27001"], CRITICAL, "SEC")
add_rule("SEC_STRIPE_KEY", r"\b[rs]k_live_[0-9a-zA-Z]{24}\b", ["PCI-DSS", "ISO 27001"], CRITICAL, "SEC")
add_rule("SEC_RSA_PRIVATE_KEY", r"-----BEGIN RSA PRIVATE KEY-----", ["ISO 27001"], CRITICAL, "SEC")
add_rule("SEC_SSH_PRIVATE_KEY", r"-----BEGIN OPENSSH PRIVATE KEY-----", ["ISO 27001"], CRITICAL, "SEC")
add_rule("SEC_PGP_PRIVATE_KEY", r"-----BEGIN PGP PRIVATE KEY BLOCK-----", ["ISO 27001"], CRITICAL, "SEC")
add_rule("SEC_BASIC_AUTH", r"\b(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?\b", ["ISO 27001"], INTERNAL, "SEC")
add_rule("SEC_PASSWORD_VAR", r"\b(password|passwd|pwd|secret)\s*=\s*[\"'][^\"']+[\"']", ["ISO 27001"], CRITICAL, "SEC")
add_rule("IP_SOURCE_CODE", r"\b(?:def |class |import |console\.log|public static void)\b", ["IP Protection"], RESTRICTED, "IP")
add_rule("IP_CONFIDENTIAL_MARKER", r"\b(CONFIDENTIAL|INTERNAL ONLY|RESTRICTED|DO NOT DISTRIBUTE)\b", ["IP Protection"], INTERNAL, "IP")
add_rule("IP_M_A_MARKER", r"\b(Project [A-Z][a-z]+|Acquisition|Merger|Spin-off)\b", ["IP Protection", "SEC Insider Trading"], RESTRICTED, "IP")
add_rule("IP_SOURCE_GOLANG", r"\b(?:func |package |import \(\n|chan |defer )\b", ["IP Protection"], RESTRICTED, "IP")
add_rule("IP_SOURCE_RUST", r"\b(?:fn |impl |pub mod |mut |unsafe )\b", ["IP Protection"], RESTRICTED, "IP")
add_rule("IP_SOURCE_C", r"\b(?:#include <stdio\.h>|int main\(\)|malloc\(|free\()\b", ["IP Protection"], RESTRICTED, "IP")
add_rule("SEC_OAUTH_TOKEN", r"\bya29\.[0-9a-zA-Z_-]{130,}\b", ["ISO 27001", "SOC2"], CRITICAL, "SEC")
add_rule("SEC_JWT_TOKEN", r"\beyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*\b", ["ISO 27001"], RESTRICTED, "SEC")
add_rule("SEC_TWILIO_API", r"\bSK[a-z0-9]{32}\b", ["ISO 27001"], CRITICAL, "SEC")
add_rule("SEC_SENDGRID_API", r"\bSG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}\b", ["ISO 27001"], CRITICAL, "SEC")
add_rule("SEC_FACEBOOK_ACCESS", r"\bEAACEdEose0cBA[a-zA-Z0-9]+\b", ["ISO 27001"], CRITICAL, "SEC")

if __name__ == "__main__":
    output_path = os.path.join(os.path.dirname(__file__), "app", "engines", "compliance_rules.json")
    with open(output_path, "w") as f:
        json.dump(rules, f, indent=4)
    print(f"Successfully generated {len(rules)} compliance templates to {output_path}")
