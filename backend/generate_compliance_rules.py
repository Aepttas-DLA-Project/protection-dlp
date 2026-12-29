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

def add_rule(
    name,
    regex,
    frameworks,
    data_class,
    prefix="DLP",
    keywords=None,
    license="MIT",
    source="aepttasshield-clean-room",
    validator=None,
):
    global rule_counter
    rule_id = f"{prefix}-{str(rule_counter).zfill(3)}"
    entry = {
        "name": name,
        "regex": regex,
        "frameworks": frameworks,
        "data_class": data_class,
        "rule_id": rule_id,
        "license": license,
        "source": source,
    }
    if keywords:
        entry["keywords"] = keywords
    if validator:
        entry["validator"] = validator
    rules.append(entry)
    rule_counter += 1

# --- FINANCIAL (PCI-DSS, SOX, GLBA) ---
# 1-20: Basic Financials
add_rule("PCI_CREDIT_CARD", r"\b(?:\d[ -]*?){13,16}\b", ["PCI-DSS", "GLBA", "SAMA"], RESTRICTED, "PCI", validator="luhn")
add_rule("PCI_CVV", r"\b(?:cvv|cvc|cid|cvv2|cvc2|security\s*code)\s*[:=#]?\s*\d{3,4}\b", ["PCI-DSS", "SAMA"], CRITICAL, "PCI", keywords=["cvv", "cvc", "cid", "cvv2", "cvc2", "security code"])
add_rule("FIN_ABA_ROUTING", r"\b(0[0-9]|1[0-2]|2[1-9]|3[0-2]|6[1-9]|7[0-2]|80)\d{7}\b", ["SOX", "GLBA"], RESTRICTED, "FIN")
add_rule("FIN_SWIFT_BIC", r"\b(?:swift|bic)(?:\s*code)?\s*[:=#]?\s*[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?\b", ["SOX", "AML"], CONFIDENTIAL, "FIN", keywords=["swift", "bic"])
add_rule("FIN_UK_SORT_CODE", r"\b(?:sort\s*code)\s*[:=#]?\s*\d{2}[- ]\d{2}[- ]\d{2}\b", ["SOX", "GDPR"], CONFIDENTIAL, "FIN", keywords=["sort code", "sort"])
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
add_rule(
    "PHI_US_NPI",
    r"\b(?:npi|national\s*provider(?:\s*identifier)?)\s*[:=#]?\s*\d{10}\b",
    ["HIPAA"],
    CONFIDENTIAL,
    "PHI",
    keywords=["npi", "national provider"],
)
add_rule("PHI_US_DEA", r"\b[a-zA-Z]{2}[0-9]{7}\b", ["HIPAA"], RESTRICTED, "PHI")
add_rule(
    "PHI_UK_NHS",
    r"\b(?:nhs(?:\s*(?:no|num|number|#))?)\s*[:=#]?\s*\d{3}[ -]?\d{3}[ -]?\d{4}\b",
    ["HIPAA", "GDPR"],
    RESTRICTED,
    "PHI",
    keywords=["nhs"],
)
add_rule("PHI_BLOOD_TYPE", r"\b(A|B|AB|O)[+-]\b", ["HIPAA"], CONFIDENTIAL, "PHI")
for medical_term in ["cancer", "diabetes", "hiv", "hiv+", "aids", "pregnancy", "abortion", "syphilis", "chemotherapy", "psychiatric"]:
    add_rule(f"PHI_TERM_{medical_term.upper()}", f"\\b{medical_term}\\b", ["HIPAA"], CONFIDENTIAL, "PHI")

# --- PII (GDPR, DPDP, CCPA, PIPL) ---
# 101-130: Personal Identifiers
# 101-130: Personal Identifiers
add_rule("PII_EMAIL", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,7}\b", ["DPDP", "GDPR", "CCPA", "PDPL"], CONFIDENTIAL, "PII")
add_rule(
    "PII_PHONE_NUMBER",
    r"\b(?:\+\d{1,3}[-. ]?)?(?:\(\d{3}\)[-. ]?|\d{3}[-. ])\d{3}[-. ]\d{4}(?: *x\d+)?\b",
    ["DPDP", "GDPR", "CCPA", "PDPL"],
    CONFIDENTIAL,
    "PII",
)
add_rule(
    "PII_SA_NID",
    r"\b(?:nid|national\s*id|saudi\s*id)\s*[:=#]?\s*[12]\d{9}\b",
    ["PDPL"],
    RESTRICTED,
    "PII",
    keywords=["nid", "national id", "saudi id"],
)
add_rule("PII_SA_MOBILE", r"\b(?:\+?966|0)?5\d{8}\b", ["PDPL"], CONFIDENTIAL, "PII")
add_rule(
    "PII_SA_CRN",
    r"\b(?:crn|commercial\s*reg(?:istration)?)\s*[:=#]?\s*[12457]\d{9}\b",
    ["PDPL", "SAMA"],
    RESTRICTED,
    "PII",
    keywords=["crn", "commercial reg"],
)
add_rule("PII_US_SSN", r"\b\d{3}-\d{2}-\d{4}\b", ["GDPR", "CCPA", "HIPAA"], RESTRICTED, "PII")
add_rule("PII_UK_NINO", r"\b[A-CEGHJ-PR-TW-Z]{1}[A-CEGHJ-NPR-TW-Z]{1}[0-9]{6}[A-D]{1}\b", ["GDPR"], RESTRICTED, "PII")
add_rule("PII_IN_AADHAAR", r"\b\d{4}\s?\d{4}\s?\d{4}\b", ["DPDP"], RESTRICTED, "PII")
add_rule("PII_IN_PAN", r"\b[A-Z]{5}[0-9]{4}[A-Z]{1}\b", ["DPDP"], RESTRICTED, "PII")
add_rule(
    "PII_AU_TFN",
    r"\b(?:tfn|tax\s*file(?:\s*number)?)\s*[:=#]?\s*\d{3}[- ]?\d{3}[- ]?\d{2,3}\b",
    ["GDPR"],
    RESTRICTED,
    "PII",
    keywords=["tfn", "tax file"],
)
add_rule("PII_FR_NIR", r"\b[12]\s?\d{2}\s?(0[1-9]|1[0-2])\s?(2[A-B]|[0-9]{2})\s?\d{3}\s?\d{3}\s?\d{2}\b", ["GDPR"], RESTRICTED, "PII")
add_rule("PII_IT_CODICE_FISCALE", r"\b[A-Z]{6}\d{2}[A-Z]\d{2}[A-Z]\d{3}[A-Z]\b", ["GDPR"], RESTRICTED, "PII")
add_rule("PII_CA_SIN", r"\b\d{3}-\d{3}-\d{3}\b", ["CCPA", "GDPR"], RESTRICTED, "PII")
add_rule("PII_ES_DNI", r"\b\d{8}[A-HJ-NP-TV-Z]\b", ["GDPR"], RESTRICTED, "PII")

# Context-gated passport rule (deduplicated from 20 identical generic patterns)
add_rule(
    "PII_PASSPORT_NUMBER",
    r"\b(?:passport(?:\s*(?:no|num|number|#))?)\s*[:=#]?\s*[A-Z0-9]{6,9}\b",
    ["GDPR", "DPDP", "CCPA"],
    RESTRICTED,
    "PII",
    keywords=["passport"],
)

# --- SECURITY & IP (ISO 27001, SOC2, SEC) ---
# 131-150+: Credentials and Secrets
add_rule("SEC_AWS_ACCESS_KEY", r"\bAKIA[0-9A-Z]{16}\b", ["ISO 27001", "SOC2"], CRITICAL, "SEC")
add_rule("SEC_AWS_SECRET_KEY", r"\b(?:aws_secret_access_key|aws_secret_key|secret_access_key)\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{40}['\"]?\b", ["ISO 27001", "SOC2"], CRITICAL, "SEC", keywords=["aws_secret_access_key", "aws_secret_key", "secret_access_key"])
add_rule("SEC_GCP_API_KEY", r"\bAIza[a-zA-Z0-9_-]{35}\b", ["ISO 27001", "SOC2"], CRITICAL, "SEC")
add_rule("SEC_AZURE_SAS", r"\bsig=[a-zA-Z0-9%+\/]{43,}\b", ["ISO 27001"], CRITICAL, "SEC")
add_rule("SEC_GITHUB_TOKEN", r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36}\b", ["ISO 27001"], CRITICAL, "SEC")
add_rule("SEC_SLACK_TOKEN", r"\bxox[baprs]-[0-9]{12}-[0-9]{12}-[a-zA-Z0-9]{24}\b", ["ISO 27001"], CRITICAL, "SEC")
add_rule("SEC_STRIPE_KEY", r"\b[rs]k_live_[0-9a-zA-Z]{24}\b", ["PCI-DSS", "ISO 27001"], CRITICAL, "SEC")
add_rule("SEC_RSA_PRIVATE_KEY", r"-----BEGIN RSA PRIVATE KEY-----", ["ISO 27001"], CRITICAL, "SEC")
add_rule("SEC_SSH_PRIVATE_KEY", r"-----BEGIN OPENSSH PRIVATE KEY-----", ["ISO 27001"], CRITICAL, "SEC")
add_rule("SEC_PGP_PRIVATE_KEY", r"-----BEGIN PGP PRIVATE KEY BLOCK-----", ["ISO 27001"], CRITICAL, "SEC")
add_rule("SEC_BASIC_AUTH", r"\bAuthorization\s*:\s*Basic\s+[A-Za-z0-9+/]{8,}={0,2}\b", ["ISO 27001"], INTERNAL, "SEC", keywords=["authorization", "basic"])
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

# --- PHASE 2 EXPANSION: CLOUD, AI, DEVOPS, SAAS & DATABASE SECRETS (MIT / Apache-2.0 / Clean-Room) ---
# Patterns inspired by standard vendor token formats (Gitleaks MIT / Betterleaks MIT / Kingfisher Apache-2.0 style; NO wordfreq, NO AGPL, NO CC-BY-ND)
phase2_secrets = [
    ("SEC_OPENAI_API_KEY", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b", ["ISO 27001", "SOC2"], CRITICAL, ["sk-"], "MIT", "clean-room-vendor-prefix"),
    ("SEC_ANTHROPIC_API_KEY", r"\bsk-ant-(?:api03|admin01)-[A-Za-z0-9_-]{40,}\b", ["ISO 27001", "SOC2"], CRITICAL, ["sk-ant-"], "MIT", "clean-room-vendor-prefix"),
    ("SEC_HUGGINGFACE_TOKEN", r"\bhf_[A-Za-z0-9]{34,}\b", ["ISO 27001", "SOC2"], CRITICAL, ["hf_"], "MIT", "gitleaks-compatible-pattern"),
    ("SEC_GROQ_API_KEY", r"\bgsk_[A-Za-z0-9]{48,}\b", ["ISO 27001", "SOC2"], CRITICAL, ["gsk_"], "MIT", "clean-room-vendor-prefix"),
    ("SEC_PERPLEXITY_API_KEY", r"\bpplx-[A-Za-z0-9]{40,}\b", ["ISO 27001", "SOC2"], CRITICAL, ["pplx-"], "MIT", "clean-room-vendor-prefix"),
    ("SEC_AWS_SESSION_TOKEN", r"\b(?:aws_session_token)\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{100,}['\"]?\b", ["ISO 27001", "SOC2"], CRITICAL, ["aws_session_token"], "MIT", "clean-room-context"),
    ("SEC_AWS_MWS_KEY", r"\bamzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", ["ISO 27001", "SOC2"], CRITICAL, ["amzn.mws."], "MIT", "gitleaks-compatible-pattern"),
    ("SEC_AZURE_CLIENT_SECRET", r"\b(?:azure_client_secret|client_secret)\s*[:=]\s*['\"]?[A-Za-z0-9~._-]{32,45}['\"]?\b", ["ISO 27001", "SOC2"], CRITICAL, ["azure_client_secret", "client_secret"], "MIT", "clean-room-context"),
    ("SEC_DIGITALOCEAN_PAT", r"\bdop_v1_[a-f0-9]{64}\b", ["ISO 27001", "SOC2"], CRITICAL, ["dop_v1_"], "MIT", "gitleaks-compatible-pattern"),
    ("SEC_DIGITALOCEAN_OAUTH", r"\bdoo_v1_[a-f0-9]{64}\b", ["ISO 27001", "SOC2"], CRITICAL, ["doo_v1_"], "MIT", "gitleaks-compatible-pattern"),
    ("SEC_CLOUDFLARE_API_TOKEN", r"\b(?:cloudflare_api_token|cf_api_token)\s*[:=]\s*['\"]?[A-Za-z0-9_-]{38,44}['\"]?\b", ["ISO 27001", "SOC2"], CRITICAL, ["cloudflare_api_token", "cf_api_token"], "MIT", "clean-room-context"),
    ("SEC_DATABRICKS_TOKEN", r"\bdapi[a-f0-9]{32}(?:-\d)?\b", ["ISO 27001", "SOC2"], CRITICAL, ["dapi"], "MIT", "gitleaks-compatible-pattern"),
    ("SEC_HEROKU_API_KEY", r"\b(?:heroku_api_key|heroku_key)\s*[:=]\s*['\"]?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}['\"]?\b", ["ISO 27001", "SOC2"], CRITICAL, ["heroku"], "MIT", "gitleaks-compatible-pattern"),
    ("SEC_NPM_TOKEN", r"\bnpm_[A-Za-z0-9]{36}\b", ["ISO 27001", "SOC2"], CRITICAL, ["npm_"], "MIT", "gitleaks-compatible-pattern"),
    ("SEC_PYPI_TOKEN", r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9\-_]{50,}\b", ["ISO 27001", "SOC2"], CRITICAL, ["pypi-"], "MIT", "gitleaks-compatible-pattern"),
    ("SEC_DOCKER_HUB_TOKEN", r"\bdckr_pat_[A-Za-z0-9_-]{27,}\b", ["ISO 27001", "SOC2"], CRITICAL, ["dckr_pat_"], "MIT", "gitleaks-compatible-pattern"),
    ("SEC_HASHICORP_TERRAFORM_TOKEN", r"\b[a-z0-9]{14}\.atlasv1\.[a-z0-9\-_=]{60,70}\b", ["ISO 27001", "SOC2"], CRITICAL, ["atlasv1"], "MIT", "gitleaks-compatible-pattern"),
    ("SEC_HASHICORP_VAULT_TOKEN", r"\bhv[bs]\.[A-Za-z0-9_-]{24,}\b", ["ISO 27001", "SOC2"], CRITICAL, ["hvs.", "hvb."], "MIT", "gitleaks-compatible-pattern"),
    ("SEC_GITHUB_FINE_GRAINED_PAT", r"\bgithub_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}\b", ["ISO 27001", "SOC2"], CRITICAL, ["github_pat_"], "MIT", "gitleaks-compatible-pattern"),
    ("SEC_GITLAB_PAT", r"\bglpat-[A-Za-z0-9\-_]{20,}\b", ["ISO 27001", "SOC2"], CRITICAL, ["glpat-"], "MIT", "gitleaks-compatible-pattern"),
    ("SEC_GITLAB_RUNNER_TOKEN", r"\bglrt-[A-Za-z0-9\-_]{20,}\b", ["ISO 27001", "SOC2"], CRITICAL, ["glrt-"], "MIT", "gitleaks-compatible-pattern"),
    ("SEC_ATLASSIAN_API_TOKEN", r"\bATATT3xFfGF0[A-Za-z0-9\-_=]{40,}\b", ["ISO 27001", "SOC2"], CRITICAL, ["atatt3x"], "MIT", "clean-room-vendor-prefix"),
    ("SEC_BITBUCKET_APP_PASSWORD", r"\bATBB[A-Za-z0-9]{24,}\b", ["ISO 27001", "SOC2"], CRITICAL, ["atbb"], "MIT", "clean-room-vendor-prefix"),
    ("SEC_SLACK_WEBHOOK", r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{24}", ["ISO 27001", "SOC2"], CRITICAL, ["hooks.slack.com"], "MIT", "gitleaks-compatible-pattern"),
    ("SEC_DISCORD_WEBHOOK", r"https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/\d{17,20}/[A-Za-z0-9_-]{60,70}", ["ISO 27001", "SOC2"], CRITICAL, ["discord"], "MIT", "gitleaks-compatible-pattern"),
    ("SEC_TELEGRAM_BOT_TOKEN", r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b", ["ISO 27001", "SOC2"], CRITICAL, [":"], "MIT", "gitleaks-compatible-pattern"),
    ("SEC_MAILGUN_API_KEY", r"\bkey-[0-9a-f]{32}\b", ["ISO 27001", "SOC2"], CRITICAL, ["key-"], "MIT", "gitleaks-compatible-pattern"),
    ("SEC_MAILCHIMP_API_KEY", r"\b[0-9a-f]{32}-us\d{1,2}\b", ["ISO 27001", "SOC2"], CRITICAL, ["-us"], "MIT", "gitleaks-compatible-pattern"),
    ("SEC_HUBSPOT_API_KEY", r"\bpat-(?:na1|eu1)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", ["ISO 27001", "SOC2"], CRITICAL, ["pat-na1-", "pat-eu1-"], "MIT", "clean-room-vendor-prefix"),
    ("SEC_SHOPIFY_ACCESS_TOKEN", r"\bshpat_[a-fA-F0-9]{32}\b", ["ISO 27001", "SOC2"], CRITICAL, ["shpat_"], "MIT", "gitleaks-compatible-pattern"),
    ("SEC_SHOPIFY_CUSTOM_APP_TOKEN", r"\bshpca_[a-fA-F0-9]{32}\b", ["ISO 27001", "SOC2"], CRITICAL, ["shpca_"], "MIT", "gitleaks-compatible-pattern"),
    ("SEC_SQUARE_ACCESS_TOKEN", r"\bsq0atp-[A-Za-z0-9\-_]{22}\b", ["PCI-DSS", "ISO 27001"], CRITICAL, ["sq0atp-"], "MIT", "gitleaks-compatible-pattern"),
    ("SEC_SQUARE_OAUTH_SECRET", r"\bsq0csp-[A-Za-z0-9\-_]{43}\b", ["PCI-DSS", "ISO 27001"], CRITICAL, ["sq0csp-"], "MIT", "gitleaks-compatible-pattern"),
    ("SEC_LINEAR_API_KEY", r"\blin_api_[A-Za-z0-9]{40}\b", ["ISO 27001", "SOC2"], CRITICAL, ["lin_api_"], "MIT", "gitleaks-compatible-pattern"),
    ("SEC_NOTION_TOKEN", r"\bsecret_[A-Za-z0-9]{43}\b", ["ISO 27001", "SOC2"], CRITICAL, ["secret_"], "MIT", "clean-room-vendor-prefix"),
    ("SEC_AIRTABLE_API_KEY", r"\bpat[A-Za-z0-9]{14}\.[a-f0-9]{64}\b", ["ISO 27001", "SOC2"], CRITICAL, ["pat"], "MIT", "clean-room-vendor-prefix"),
    ("SEC_SUPABASE_SERVICE_KEY", r"\bsbp_[a-f0-9]{40}\b", ["ISO 27001", "SOC2"], CRITICAL, ["sbp_"], "MIT", "clean-room-vendor-prefix"),
    ("SEC_VERCEL_TOKEN", r"\b(?:vercel_token|vercel_api_token)\s*[:=]\s*['\"]?[A-Za-z0-9]{24,}['\"]?\b", ["ISO 27001", "SOC2"], CRITICAL, ["vercel"], "MIT", "clean-room-context"),
    ("SEC_NETLIFY_TOKEN", r"\b(?:netlify_auth_token|netlify_token)\s*[:=]\s*['\"]?[A-Za-z0-9_-]{32,}['\"]?\b", ["ISO 27001", "SOC2"], CRITICAL, ["netlify"], "MIT", "clean-room-context"),
    ("SEC_SENTRY_AUTH_TOKEN", r"\bsntrys_[A-Za-z0-9+/=]{40,}\b", ["ISO 27001", "SOC2"], CRITICAL, ["sntrys_"], "MIT", "clean-room-vendor-prefix"),
    ("SEC_DATADOG_API_KEY", r"\b(?:dd_api_key|datadog_api_key)\s*[:=]\s*['\"]?[a-f0-9]{32}['\"]?\b", ["ISO 27001", "SOC2"], CRITICAL, ["dd_api_key", "datadog_api_key"], "MIT", "clean-room-context"),
    ("SEC_NEWRELIC_USER_KEY", r"\bNRAK-[A-Z0-9]{27}\b", ["ISO 27001", "SOC2"], CRITICAL, ["nrak-"], "MIT", "gitleaks-compatible-pattern"),
    ("SEC_GRAFANA_SERVICE_TOKEN", r"\bglsa_[A-Za-z0-9]{32}_[a-f0-9]{8}\b", ["ISO 27001", "SOC2"], CRITICAL, ["glsa_"], "MIT", "gitleaks-compatible-pattern"),
    ("SEC_PAGERDUTY_API_KEY", r"\bpagerduty[_-]?api[_-]?key\s*[:=]\s*['\"]?[A-Za-z0-9+_-]{20}['\"]?\b", ["ISO 27001", "SOC2"], CRITICAL, ["pagerduty"], "MIT", "clean-room-context"),
    ("SEC_MAPBOX_SECRET_TOKEN", r"\bsk\.eyJ[A-Za-z0-9_-]{40,}\.[A-Za-z0-9_-]{10,}\b", ["ISO 27001", "SOC2"], CRITICAL, ["sk.eyj"], "MIT", "gitleaks-compatible-pattern"),
    ("SEC_AGE_SECRET_KEY", r"\bAGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}\b", ["ISO 27001", "SOC2"], CRITICAL, ["age-secret-key-1"], "Apache-2.0", "kingfisher-style-pattern"),
    ("SEC_EC_PRIVATE_KEY", r"-----BEGIN EC PRIVATE KEY-----", ["ISO 27001", "SOC2"], CRITICAL, ["begin ec private key"], "MIT", "aepttasshield-clean-room"),
    ("SEC_DSA_PRIVATE_KEY", r"-----BEGIN DSA PRIVATE KEY-----", ["ISO 27001", "SOC2"], CRITICAL, ["begin dsa private key"], "MIT", "aepttasshield-clean-room"),
    ("SEC_PKCS8_PRIVATE_KEY", r"-----BEGIN (?:ENCRYPTED )?PRIVATE KEY-----", ["ISO 27001", "SOC2"], CRITICAL, ["private key-----"], "MIT", "aepttasshield-clean-room"),
    ("SEC_DB_POSTGRES_URI", r"\bpostgres(?:ql)?://[^:\s/]+:[^@\s/]+@[^\s/]+(?::\d+)?/[^\s\"']+\b", ["ISO 27001", "SOC2"], CRITICAL, ["postgres"], "MIT", "clean-room-uri"),
    ("SEC_DB_MYSQL_URI", r"\bmysql://[^:\s/]+:[^@\s/]+@[^\s/]+(?::\d+)?/[^\s\"']+\b", ["ISO 27001", "SOC2"], CRITICAL, ["mysql://"], "MIT", "clean-room-uri"),
    ("SEC_DB_MONGODB_URI", r"\bmongodb(?:\+srv)?://[^:\s/]+:[^@\s/]+@[^\s/]+\b", ["ISO 27001", "SOC2"], CRITICAL, ["mongodb"], "MIT", "clean-room-uri"),
    ("SEC_DB_REDIS_URI", r"\brediss?://[^:\s/]*:[^@\s/]+@[^\s/]+(?::\d+)?\b", ["ISO 27001", "SOC2"], CRITICAL, ["redis"], "MIT", "clean-room-uri"),
    ("SEC_JDBC_CONNECTION_STRING", r"\bjdbc:[a-z0-9+]+://[^\s\"']*(?:password|pwd)=[^\s&\"']+", ["ISO 27001", "SOC2"], CRITICAL, ["jdbc:"], "MIT", "clean-room-uri"),
    ("SEC_STRIPE_RESTRICTED_KEY", r"\brk_test_[0-9a-zA-Z]{24,}\b", ["PCI-DSS", "ISO 27001"], HIGH if "HIGH" in globals() else CONFIDENTIAL, ["rk_test_"], "MIT", "gitleaks-compatible-pattern"),
]
for name, rx, fws, dc, kws, lic, src in phase2_secrets:
    add_rule(name, rx, fws, dc, "SEC", keywords=kws, license=lic, source=src)

# --- PHASE 2 EXPANSION: REGIONAL PII / PHI / FINANCIAL IDENTIFIERS (Clean-Room, Context-Gated) ---
phase2_pii_phi_fin = [
    ("PII_US_ITIN", r"\b(?:itin)\s*[:=#]?\s*9\d{2}-(?:7[0-9]|8[0-8]|9[0-2]|9[4-9])-\d{4}\b", ["CCPA", "GLBA"], RESTRICTED, "PII", ["itin"], None),
    ("PII_US_DRIVERS_LICENSE", r"\b(?:driver'?s?\s*licen[cs]e|dl)\s*(?:no|num|number|#)?\s*[:=#]?\s*[A-Z0-9-]{6,15}\b", ["CCPA"], RESTRICTED, "PII", ["driver", "license", "licence"], None),
    ("PII_IN_VOTER_ID", r"\b(?:epic|voter\s*id)\s*[:=#]?\s*[A-Z]{3}\d{7}\b", ["DPDP"], RESTRICTED, "PII", ["epic", "voter"], None),
    ("PII_IN_IFSC", r"\b(?:ifsc)\s*[:=#]?\s*[A-Z]{4}0[A-Z0-9]{6}\b", ["DPDP", "SOX"], CONFIDENTIAL, "FIN", ["ifsc"], None),
    ("PII_IN_GSTIN", r"\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b", ["DPDP", "SOX"], CONFIDENTIAL, "FIN", None, None),
    ("PII_IN_UPI_ID", r"\b(?:upi)\s*[:=#]?\s*[a-zA-Z0-9._-]{2,256}@[a-zA-Z]{2,64}\b", ["DPDP", "PCI-DSS"], CONFIDENTIAL, "FIN", ["upi"], None),
    ("PII_SA_IQAMA", r"\b(?:iqama)\s*[:=#]?\s*2\d{9}\b", ["PDPL", "SAMA"], RESTRICTED, "PII", ["iqama"], None),
    ("PII_AE_EMIRATES_ID", r"\b784-\d{4}-\d{7}-\d\b", ["GDPR"], RESTRICTED, "PII", None, None),
    ("PII_BR_CPF", r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b", ["GDPR"], RESTRICTED, "PII", None, None),
    ("PII_BR_CNPJ", r"\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b", ["GDPR", "SOX"], CONFIDENTIAL, "FIN", None, None),
    ("PII_EU_VAT_DE", r"\bDE\d{9}\b", ["GDPR", "SOX"], CONFIDENTIAL, "FIN", None, None),
    ("PII_EU_VAT_FR", r"\bFR[A-HJ-NP-Z0-9]{2}\d{9}\b", ["GDPR", "SOX"], CONFIDENTIAL, "FIN", None, None),
    ("PII_NL_BSN", r"\b(?:bsn|burgerservicenummer)\s*[:=#]?\s*\d{9}\b", ["GDPR"], RESTRICTED, "PII", ["bsn", "burgerservicenummer"], None),
    ("PII_PL_PESEL", r"\b(?:pesel)\s*[:=#]?\s*\d{11}\b", ["GDPR"], RESTRICTED, "PII", ["pesel"], None),
    ("PII_SE_PERSONNUMMER", r"\b(?:personnummer)\s*[:=#]?\s*(?:19|20)?\d{6}[-+]\d{4}\b", ["GDPR"], RESTRICTED, "PII", ["personnummer"], None),
    ("PII_ES_NIE", r"\b[XYZ]\d{7}[A-Z]\b", ["GDPR"], RESTRICTED, "PII", None, None),
    ("PII_SG_NRIC", r"\b[STFG]\d{7}[A-Z]\b", ["GDPR"], RESTRICTED, "PII", None, None),
    ("PII_KR_RRN", r"\b(?:rrn|resident\s*registration)\s*[:=#]?\s*\d{6}-[1-4]\d{6}\b", ["GDPR"], RESTRICTED, "PII", ["rrn", "resident registration"], None),
    ("PHI_MRN_CONTEXT", r"\b(?:mrn|medical\s*record(?:\s*(?:no|num|number|#))?)\s*[:=#]?\s*[A-Z0-9-]{6,14}\b", ["HIPAA", "HITECH"], RESTRICTED, "PHI", ["mrn", "medical record"], None),
    ("PHI_HEALTH_PLAN_ID", r"\b(?:member\s*id|health\s*plan\s*id|subscriber\s*id)\s*[:=#]?\s*[A-Z0-9-]{7,16}\b", ["HIPAA", "HITECH"], RESTRICTED, "PHI", ["member id", "health plan", "subscriber id"], None),
    ("FIN_US_ROUTING_CONTEXT", r"\b(?:routing(?:\s*(?:no|num|number|#))?|aba)\s*[:=#]?\s*(?:0[0-9]|1[0-2]|2[1-9]|3[0-2]|6[1-9]|7[0-2]|80)\d{7}\b", ["SOX", "GLBA"], RESTRICTED, "FIN", ["routing", "aba"], None),
    ("FIN_WIRE_ACCOUNT_CONTEXT", r"\b(?:bank\s*account|acct|account\s*(?:no|num|number|#))\s*[:=#]?\s*\d{8,17}\b", ["SOX", "GLBA", "PCI-DSS"], RESTRICTED, "FIN", ["bank account", "acct", "account"], None),
    ("FIN_IBAN_GENERIC_CONTEXT", r"\b(?:iban)\s*[:=#]?\s*[A-Z]{2}\d{2}[A-Z0-9 ]{11,30}\b", ["GDPR", "SOX", "SAMA"], CONFIDENTIAL, "FIN", ["iban"], "iban_mod97"),
]
for name, rx, fws, dc, pfx, kws, val in phase2_pii_phi_fin:
    add_rule(name, rx, fws, dc, pfx, keywords=kws, license="MIT", source="aepttasshield-clean-room", validator=val)

if __name__ == "__main__":
    output_path = os.path.join(os.path.dirname(__file__), "app", "engines", "compliance_rules.json")
    with open(output_path, "w") as f:
        json.dump(rules, f, indent=4)
    print(f"Successfully generated {len(rules)} compliance templates to {output_path}")
