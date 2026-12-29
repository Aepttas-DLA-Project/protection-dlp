-- AepttasShield Phase 3: Idempotent Compliance Frameworks & Controls Seed
-- Strictly MIT / clean-room / public-domain metadata ONLY.
-- No AGPL, no CC BY-ND, no CC-BY-SA, no verbatim ISO/PCI/SOC 2 prose.
-- Safe to execute repeatedly (idempotent WHERE NOT EXISTS / ON CONFLICT).

-- 1. Compliance Frameworks (preserves existing 4 + adds NIST CSF, ISO 27001, SOC 2)
INSERT INTO public.compliance_frameworks (name, version, description, status)
SELECT 'DPDP Act', '2023', 'India Digital Personal Data Protection Act 2023 (clean-room DLP control mapping).', 'ACTIVE'
WHERE NOT EXISTS (SELECT 1 FROM public.compliance_frameworks WHERE name = 'DPDP Act');
INSERT INTO public.compliance_frameworks (name, version, description, status)
SELECT 'GDPR', '2018', 'EU General Data Protection Regulation (clean-room DLP control mapping).', 'ACTIVE'
WHERE NOT EXISTS (SELECT 1 FROM public.compliance_frameworks WHERE name = 'GDPR');
INSERT INTO public.compliance_frameworks (name, version, description, status)
SELECT 'HIPAA', '1996', 'US Health Insurance Portability and Accountability Act Security Rule (public-domain metadata).', 'ACTIVE'
WHERE NOT EXISTS (SELECT 1 FROM public.compliance_frameworks WHERE name = 'HIPAA');
INSERT INTO public.compliance_frameworks (name, version, description, status)
SELECT 'PCI-DSS', '4.0', 'Payment Card Industry Data Security Standard v4.0 (clean-room IDs and paraphrased metadata only).', 'ACTIVE'
WHERE NOT EXISTS (SELECT 1 FROM public.compliance_frameworks WHERE name = 'PCI-DSS');
INSERT INTO public.compliance_frameworks (name, version, description, status)
SELECT 'NIST CSF', '2.0', 'NIST Cybersecurity Framework 2.0 (US federal public-domain metadata).', 'ACTIVE'
WHERE NOT EXISTS (SELECT 1 FROM public.compliance_frameworks WHERE name = 'NIST CSF');
INSERT INTO public.compliance_frameworks (name, version, description, status)
SELECT 'ISO 27001', '2022', 'ISO/IEC 27001:2022 Annex A (clean-room IDs and paraphrased metadata only).', 'ACTIVE'
WHERE NOT EXISTS (SELECT 1 FROM public.compliance_frameworks WHERE name = 'ISO 27001');
INSERT INTO public.compliance_frameworks (name, version, description, status)
SELECT 'SOC 2', '2017/2022', 'AICPA Trust Services Criteria (clean-room IDs and paraphrased metadata only).', 'ACTIVE'
WHERE NOT EXISTS (SELECT 1 FROM public.compliance_frameworks WHERE name = 'SOC 2');

-- 2. Compliance Controls (idempotent per framework_id + control_code)
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'SEC-4', 'Lawful Processing Basis', 'Ensure personal data is processed only for lawful purposes covered by active policy rules.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'DPDP Act'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'SEC-6', 'Consent and Purpose Limitation', 'Restrict transfer of personal data outside approved channels and declared purposes.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'DPDP Act'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'SEC-8(4)', 'Technical and Organizational Controls', 'Enforce automated detection and blocking controls for Indian PII such as Aadhaar and PAN.', 'CRITICAL'
FROM public.compliance_frameworks f WHERE f.name = 'DPDP Act'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'SEC-8(5)', 'Reasonable Security Safeguards', 'Prevent unauthorized exfiltration of personal data via USB, email, cloud, and GenAI prompts.', 'CRITICAL'
FROM public.compliance_frameworks f WHERE f.name = 'DPDP Act'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'SEC-8(6)', 'Personal Data Breach Audit Trail', 'Maintain structured incident and policy decision logs supporting breach reporting timelines.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'DPDP Act'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'SEC-8(7)', 'Retention and Erasure Support', 'Track data locations through discovery and lineage scans to support deletion requests.', 'MEDIUM'
FROM public.compliance_frameworks f WHERE f.name = 'DPDP Act'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'SEC-10', 'Significant Data Fiduciary Oversight', 'Apply elevated risk scoring, periodic review, and exception expiry for high-impact data flows.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'DPDP Act'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'SEC-16', 'Cross-Border Transfer Restriction', 'Monitor and gate outbound transfers of personal data to unapproved external destinations.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'DPDP Act'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'Art.5(1)(f)', 'Integrity and Confidentiality', 'Protect personal data against accidental loss, unauthorized disclosure, or alteration.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'GDPR'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'Art.24', 'Controller Accountability', 'Maintain versioned DLP policies and decision audit logs demonstrating governance.', 'MEDIUM'
FROM public.compliance_frameworks f WHERE f.name = 'GDPR'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'Art.25', 'Data Protection by Design and Default', 'Enforce inline redaction, masking, and least-exposure defaults across monitored channels.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'GDPR'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'Art.28', 'Processor Transfer Controls', 'Verify approved destinations and exceptions before external processor sharing.', 'MEDIUM'
FROM public.compliance_frameworks f WHERE f.name = 'GDPR'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'Art.30', 'Processing Activity Records', 'Record channel lineage, classification tags, and policy outcomes for EU personal data.', 'MEDIUM'
FROM public.compliance_frameworks f WHERE f.name = 'GDPR'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'Art.32', 'Security of Processing', 'Apply technical controls including secret/PII detection, EDM hashing, and endpoint enforcement.', 'CRITICAL'
FROM public.compliance_frameworks f WHERE f.name = 'GDPR'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'Art.33', 'Breach Notification Readiness', 'Generate timestamped SOC evidence logs supporting rapid assessment of exposure events.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'GDPR'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'Art.44', 'Cross-Border Transfer Governance', 'Evaluate outbound cloud, email, and GenAI egress against approved domain lists.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'GDPR'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'Art.46', 'Transfer Safeguard Enforcement', 'Require time-bounded policy exceptions for authorized transfers to external recipients.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'GDPR'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, '164.308(a)(1)', 'Security Management Process', 'Assess sensitive PHI exposure risks continuously and apply prioritized DLP policies.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'HIPAA'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, '164.308(a)(3)', 'Workforce Security Controls', 'Restrict PHI handling and exception grants to authorized principals with expiry dates.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'HIPAA'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, '164.308(a)(5)', 'Security Awareness Reinforcement', 'Surface policy warnings and user-facing messages when potential PHI leakage occurs.', 'MEDIUM'
FROM public.compliance_frameworks f WHERE f.name = 'HIPAA'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, '164.308(a)(6)', 'Security Incident Procedures', 'Capture, escalate, and retain evidence for blocked or alerted PHI exfiltration events.', 'CRITICAL'
FROM public.compliance_frameworks f WHERE f.name = 'HIPAA'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, '164.310(b)', 'Workstation and Media Safeguards', 'Monitor clipboard, print, screenshot, and removable USB transfers involving PHI.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'HIPAA'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, '164.312(a)(1)', 'Access and Exfiltration Controls', 'Detect and block unauthorized access or movement of clinical identifiers and MRNs.', 'CRITICAL'
FROM public.compliance_frameworks f WHERE f.name = 'HIPAA'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, '164.312(b)', 'Audit Controls', 'Maintain append-only policy evaluation and compliance audit history records.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'HIPAA'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, '164.312(e)(1)', 'Transmission Security', 'Inspect and gate outbound email, cloud upload, and GenAI transmissions carrying PHI.', 'CRITICAL'
FROM public.compliance_frameworks f WHERE f.name = 'HIPAA'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'Req-3.1', 'Minimize Stored Payment Data', 'Discover and classify cardholder data at rest to reduce unnecessary storage footprint.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'PCI-DSS'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'Req-3.4', 'Mask Card Number Exposure', 'Redact or scrub detected payment card numbers before outbound sharing or AI prompts.', 'CRITICAL'
FROM public.compliance_frameworks f WHERE f.name = 'PCI-DSS'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'Req-3.5', 'Safeguard Primary Account Numbers', 'Block unauthorized copies or exports of PAN/CVV patterns to removable media or cloud.', 'CRITICAL'
FROM public.compliance_frameworks f WHERE f.name = 'PCI-DSS'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'Req-4.2', 'Protect Card Data in Transit', 'Evaluate external email and web egress to stop unapproved transmission of payment data.', 'CRITICAL'
FROM public.compliance_frameworks f WHERE f.name = 'PCI-DSS'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'Req-6.2', 'Secure Development Secret Hygiene', 'Detect payment gateway keys, API tokens, and private keys before leaving endpoints.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'PCI-DSS'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'Req-8.2', 'Protect Authentication Credentials', 'Flag hardcoded passwords, access tokens, and Basic Auth headers across channels.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'PCI-DSS'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'Req-10.2', 'Record Security Policy Events', 'Log every detection and enforcement outcome to append-only audit and SIEM streams.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'PCI-DSS'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'Req-12.10', 'Incident Response Support', 'Link policy blocks and exceptions directly to structured compliance evidence records.', 'MEDIUM'
FROM public.compliance_frameworks f WHERE f.name = 'PCI-DSS'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'GV.OC-03', 'Legal and Regulatory Alignment', 'Map active DLP detection rules and policies to applicable privacy and security laws.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'NIST CSF'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'GV.PO-01', 'Data Protection Policy Governance', 'Maintain versioned, auditable policies with defined actions, severities, and priorities.', 'MEDIUM'
FROM public.compliance_frameworks f WHERE f.name = 'NIST CSF'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'ID.AM-05', 'Data Sensitivity Classification', 'Classify scanned files, prompts, and events into tiered sensitivity levels.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'NIST CSF'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'ID.AM-07', 'Data and Metadata Inventory', 'Track discovered sensitive data locations and cross-channel lineage metadata.', 'MEDIUM'
FROM public.compliance_frameworks f WHERE f.name = 'NIST CSF'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'PR.DS-01', 'Data-at-Rest Protection', 'Scan endpoints and repositories to flag exposed PII, financial records, and secrets.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'NIST CSF'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'PR.DS-02', 'Data-in-Transit Protection', 'Inspect outbound email, cloud upload, and external sharing channels for restricted data.', 'CRITICAL'
FROM public.compliance_frameworks f WHERE f.name = 'NIST CSF'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'PR.DS-10', 'Data-in-Use Protection', 'Enforce real-time clipboard, screenshot, print, and GenAI prompt inspection controls.', 'CRITICAL'
FROM public.compliance_frameworks f WHERE f.name = 'NIST CSF'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'PR.AA-05', 'Scoped Exception Management', 'Grant policy exceptions only per principal with documented justification and expiry.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'NIST CSF'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'DE.CM-03', 'User Activity Anomaly Monitoring', 'Feed DLP detections into UEBA scoring to spot after-hours or chained exfiltration.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'NIST CSF'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'RS.MA-01', 'Incident Evidence and Response', 'Preserve structured evidence records tied to policy evaluations for incident triage.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'NIST CSF'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'A.5.12', 'Information Classification', 'Apply consistent sensitivity tiers across endpoints, emails, cloud uploads, and scans.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'ISO 27001'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'A.5.13', 'Information Labeling', 'Attach structured classification tags and regulatory markers to discovered assets.', 'MEDIUM'
FROM public.compliance_frameworks f WHERE f.name = 'ISO 27001'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'A.5.14', 'Information Transfer Safeguards', 'Evaluate transfers across USB, email, cloud, and mobile channels against active policy.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'ISO 27001'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'A.5.34', 'Privacy and PII Protection', 'Detect regional personal identifiers and enforce least-exposure transmission rules.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'ISO 27001'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'A.8.10', 'Data Deletion Readiness', 'Identify residual sensitive files at rest so teams can verify controlled cleanup.', 'MEDIUM'
FROM public.compliance_frameworks f WHERE f.name = 'ISO 27001'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'A.8.11', 'Data Masking and Redaction', 'Automatically redact sensitive strings before content reaches external AI tools.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'ISO 27001'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'A.8.12', 'Data Leakage Prevention', 'Operate unified endpoint and server detection rules blocking unauthorized data egress.', 'CRITICAL'
FROM public.compliance_frameworks f WHERE f.name = 'ISO 27001'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'A.8.15', 'Event Logging and Audit Trail', 'Record immutable policy evaluation outcomes, actors, timestamps, and explanations.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'ISO 27001'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'A.8.24', 'Secret and Private Key Protection', 'Detect exposed private keys, cloud credentials, and database URIs with active alerts.', 'CRITICAL'
FROM public.compliance_frameworks f WHERE f.name = 'ISO 27001'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'CC6.1', 'Logical Access Boundaries', 'Restrict sensitive data egress and privileged policy changes through authenticated APIs.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'SOC 2'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'CC6.6', 'External Boundary Protection', 'Block or quarantine sensitive payloads crossing untrusted SaaS, webmail, or AI borders.', 'CRITICAL'
FROM public.compliance_frameworks f WHERE f.name = 'SOC 2'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'CC6.7', 'Transmission Data Protection', 'Inspect outbound communications and strip or redact restricted secrets and PII.', 'CRITICAL'
FROM public.compliance_frameworks f WHERE f.name = 'SOC 2'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'CC7.2', 'Anomaly and Event Monitoring', 'Aggregate endpoint and cloud DLP alerts for UEBA anomaly detection and escalation.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'SOC 2'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'CC7.3', 'Security Event Evaluation', 'Evaluate every detection event against prioritized policy conditions and exceptions.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'SOC 2'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'CC7.4', 'Incident Response Execution', 'Generate traceable evidence and audit history rows supporting security triage.', 'MEDIUM'
FROM public.compliance_frameworks f WHERE f.name = 'SOC 2'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'C1.1', 'Confidential Data Identification', 'Identify confidential IP, credentials, and regulated records via regex and EDM hashing.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'SOC 2'
ON CONFLICT (framework_id, control_code) DO NOTHING;
INSERT INTO public.compliance_controls (framework_id, control_code, control_name, description, severity)
SELECT f.framework_id, 'C1.2', 'Confidential Data Transfer Control', 'Enforce policy actions and time-limited exceptions on outbound confidential transfers.', 'HIGH'
FROM public.compliance_frameworks f WHERE f.name = 'SOC 2'
ON CONFLICT (framework_id, control_code) DO NOTHING;
