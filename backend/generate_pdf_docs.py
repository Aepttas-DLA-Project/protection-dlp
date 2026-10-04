import os
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, HRFlowable
from reportlab.pdfgen import canvas

class NumberedCanvas(canvas.Canvas):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_page_decorations(num_pages)
            super().showPage()
        super().save()

    def draw_page_decorations(self, page_count):
        if self._pageNumber == 1:
            # Suppress header and footer on title page
            return
        self.saveState()
        self.setFont("Helvetica-Bold", 8)
        self.setFillColor(colors.HexColor("#64748b"))
        
        # Header text
        self.drawString(54, 750, "AepttasShield Enterprise DLP — Master End-to-End Architecture Specification")
        self.setStrokeColor(colors.HexColor("#cbd5e1"))
        self.setLineWidth(0.5)
        self.line(54, 742, 558, 742)
        
        # Footer text & Page numbers
        self.line(54, 45, 558, 45)
        self.setFont("Helvetica", 8)
        self.drawString(54, 32, "CONFIDENTIAL — Internal Enterprise DLP Security Architecture")
        page_str = f"Page {self._pageNumber} of {page_count}"
        self.drawRightString(558, 32, page_str)
        self.restoreState()

def build_pdf():
    pdf_filename = "AepttasShield_Architecture_End_To_End.pdf"
    output_path = os.path.join(os.path.dirname(__file__), "..", pdf_filename)
    output_path = os.path.abspath(output_path)

    doc = SimpleDocTemplate(
        output_path,
        pagesize=letter,
        leftMargin=54,
        rightMargin=54,
        topMargin=54,
        bottomMargin=54
    )

    styles = getSampleStyleSheet()
    
    title_style = ParagraphStyle(
        'TitleStyle',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=24,
        leading=28,
        textColor=colors.HexColor('#0f172a'),
        alignment=0,
        spaceAfter=10
    )
    
    subtitle_style = ParagraphStyle(
        'SubtitleStyle',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=12,
        leading=16,
        textColor=colors.HexColor('#2563eb'),
        spaceAfter=25
    )

    h1_style = ParagraphStyle(
        'H1Style',
        parent=styles['Heading1'],
        fontName='Helvetica-Bold',
        fontSize=15,
        leading=19,
        textColor=colors.HexColor('#0f172a'),
        spaceBefore=16,
        spaceAfter=10,
        keepWithNext=True
    )

    h2_style = ParagraphStyle(
        'H2Style',
        parent=styles['Heading2'],
        fontName='Helvetica-Bold',
        fontSize=11,
        leading=15,
        textColor=colors.HexColor('#1e40af'),
        spaceBefore=12,
        spaceAfter=6,
        keepWithNext=True
    )

    body_style = ParagraphStyle(
        'BodyStyle',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9.5,
        leading=14,
        textColor=colors.HexColor('#334155'),
        spaceAfter=8
    )

    code_style = ParagraphStyle(
        'CodeStyle',
        parent=styles['Normal'],
        fontName='Courier',
        fontSize=8.5,
        leading=11,
        textColor=colors.HexColor('#0f172a'),
        backColor=colors.HexColor('#f1f5f9'),
        borderColor=colors.HexColor('#cbd5e1'),
        borderWidth=0.5,
        borderPadding=6,
        spaceAfter=8
    )

    table_header_style = ParagraphStyle(
        'TableHeader',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=8.5,
        leading=11,
        textColor=colors.white,
        alignment=0
    )

    table_cell_style = ParagraphStyle(
        'TableCell',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=8.5,
        leading=11,
        textColor=colors.HexColor('#1e293b')
    )

    story = []

    # Title Page Banner
    story.append(Spacer(1, 20))
    story.append(Paragraph("AepttasShield Enterprise DLP", title_style))
    story.append(Paragraph("Master End-to-End Architecture & Technical Specification Manual", subtitle_style))
    story.append(HRFlowable(width="100%", thickness=2, color=colors.HexColor('#2563eb'), spaceAfter=20))

    # Executive Summary Box
    summary_html = """
    <b>EXECUTIVE SUMMARY:</b><br/>
    AepttasShield is a zero-trust, real-time Enterprise Data Loss Prevention (DLP) solution engineered for high-concurrency Windows endpoint protection. It monitors filesystem operations, USB removable hardware mounts, clipboard transfers, prompt submissions to LLMs, email transmissions, cloud uploads, and mobile MDM events. It correlates events across channels, computes dynamic UEBA insider risk scores, redacts sensitive PII/secrets, and streams events to SIEM systems with full SOC evidence auditability.
    """
    story.append(Paragraph(summary_html, ParagraphStyle('SummaryBox', parent=body_style, backColor=colors.HexColor('#eff6ff'), borderColor=colors.HexColor('#bfdbfe'), borderWidth=1, borderPadding=10, spaceAfter=15)))

    # Section 1: End-to-End Data Pipeline Architecture
    story.append(Paragraph("1. End-to-End Data Pipeline Architecture", h1_style))
    story.append(Paragraph("Data flows continuously from low-level OS operations through detection engines to the real-time management dashboard:", body_style))

    pipeline_steps = [
        ["Phase", "Component", "Technology", "Description & Processing Logic"],
        [
            "Phase 1",
            "Endpoint Agent",
            "Rust (Native Win32)",
            "Monitors Windows directory changes (ReadDirectoryChangesW), USB hardware mounts (cfgmgr32.dll), clipboard, print spooler, and screenshots. Spools events locally to SQLite/events.jsonl if offline."
        ],
        [
            "Phase 2",
            "Correlation Engine",
            "Rust Async Threads",
            "Correlates raw file write operations against active USB mount volumes to upgrade standard events to HIGH severity FILE_TRANSFER_TO_USB exfiltration alerts."
        ],
        [
            "Phase 3",
            "FastAPI Backend",
            "Python 3.12 / Pydantic",
            "Ingests incoming JSON events over HTTP POST /api/v1/events with X-API-Key verification. Validates schemas and streams events to in-memory store & SIEM."
        ],
        [
            "Phase 4",
            "Detection Engine",
            "Regex / EDM / Gemini",
            "Evaluates text against 140+ pre-configured compliance templates (GDPR, DPDP, HIPAA, PCI-DSS, SOX, CCPA). Performs O(1) Exact Data Match (EDM) hash lookups and Gemini multimodal vision OCR."
        ],
        [
            "Phase 5",
            "UEBA Risk Engine",
            "Python Risk Engine",
            "Calculates dynamic insider threat scores (0-100) per user/host based on event severity, after-hours execution flags (e.g. 3 AM), and cross-channel event chaining."
        ],
        [
            "Phase 6",
            "Web Control Center",
            "React 19 / Vite",
            "Polls backend APIs every 4s to display live security events, interactive evaluation test tools (GenAI, Email, CASB, Mobile, OCR, Discovery), and incident drawers."
        ]
    ]

    t1 = Table(pipeline_steps, colWidths=[50, 95, 95, 264])
    t1.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1e293b')),
        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8fafc')]),
        ('TOPPADDING', (0, 0), (-1, -1), 6),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
    ]))
    
    # Wrap text in paragraphs for table cells
    for r in range(len(pipeline_steps)):
        for c in range(len(pipeline_steps[r])):
            style = table_header_style if r == 0 else table_cell_style
            pipeline_steps[r][c] = Paragraph(pipeline_steps[r][c], style)

    story.append(t1)
    story.append(Spacer(1, 15))

    # Page Break for clean reading
    story.append(PageBreak())

    # Section 2: Complete Module & API Mapping Matrix
    story.append(Paragraph("2. Module & API Architecture Matrix", h1_style))
    story.append(Paragraph("Every sidebar module in the React control center is mapped directly to live REST API endpoints processing real data:", body_style))

    api_matrix = [
        ["Sidebar Module", "FastAPI Route", "HTTP Method", "Functionality & Data Flow"],
        ["Dashboard", "/api/v1/stats, /api/v1/events", "GET", "Aggregates security posture %, active endpoints, incident count, and dynamic timeline chart."],
        ["Endpoints", "/api/v1/events", "GET", "Groups telemetry by hostname to track online status, OS version, and event volume."],
        ["GenAI Guard", "/api/v1/genai/evaluate_prompt", "POST", "Scans user prompts for PII/Secrets, redacts sensitive text, injects compliance notes."],
        ["Email DLP", "/api/v1/email/evaluate_email", "POST", "Scans outgoing emails for external vs internal recipients, enforcing QUARANTINE or STRIP."],
        ["USB Media", "/api/v1/events", "GET", "Displays native Windows CfgMgr32.dll hardware mount events and USB file transfer correlations."],
        ["Cloud / CASB", "/api/v1/cloud/evaluate_upload", "POST", "Evaluates uploads to trusted vs untrusted domains and triggers Google Drive public link revocation."],
        ["Mobile DLP", "/api/v1/mobile/evaluate_event", "POST", "Scans Android MDM clipboard transfers and screenshot captures across app containers."],
        ["Data Discovery", "/api/v1/discovery/evaluate_file", "POST", "Scans files at rest on disk and auto-assigns regulatory compliance tags (REG_GDPR, REG_HIPAA)."],
        ["Data Classification", "/api/v1/events", "GET", "Classifies assets into RESTRICTED, CRITICAL, CONFIDENTIAL, and PUBLIC tiers."],
        ["Data Lineage", "/api/v1/events", "GET", "Traces cross-channel data movement lineage from file creation to exfiltration target."],
        ["OCR Scanner", "/api/v1/ocr/process_image", "POST", "Decodes image text payloads or Gemini Vision multimodal input to detect sensitive image text."],
        ["Exact Data Match", "/api/v1/edm/upload", "POST", "Indexes CSV database fields (HR/SSN) using SHA-256 hashes for O(1) exact matching."],
        ["Policies", "/api/v1/policies/sync", "GET", "Dynamic policy sync route pushing master regex templates to Rust agent SQLite database."],
        ["Compliance", "/api/v1/policies/sync", "GET", "Matrix mapping rule templates to GDPR, DPDP, HIPAA, PCI-DSS, SOX, CCPA, SAMA, ISO 27001."],
        ["Incidents", "/api/v1/events", "GET", "High/Critical incident command center with SOC evidence payload inspector."],
        ["UEBA Analytics", "/api/v1/ueba/risk_scores", "GET", "Calculates dynamic insider threat risk scores (0-100) based on severity and after-hours flags."],
        ["Settings", "Client State", "N/A", "Manages FastAPI Base URL and X-API-Key connection settings."]
    ]

    t2 = Table(api_matrix, colWidths=[90, 140, 50, 224])
    t2.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1e40af')),
        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8fafc')]),
        ('TOPPADDING', (0, 0), (-1, -1), 4),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
    ]))

    for r in range(len(api_matrix)):
        for c in range(len(api_matrix[r])):
            style = table_header_style if r == 0 else table_cell_style
            api_matrix[r][c] = Paragraph(api_matrix[r][c], style)

    story.append(t2)
    story.append(Spacer(1, 15))

    # Section 3: UEBA Risk Scoring Model
    story.append(Paragraph("3. UEBA Insider Risk Calculation Model", h1_style))
    story.append(Paragraph("The UEBA risk engine continuously analyzes incoming security events and computes dynamic risk scores for each user/hostname using the following mathematical model:", body_style))
    
    formula_code = """RiskScore = min(100, BaseScore + SeverityImpact + AfterHoursMultiplier + CrossChannelChainingBonus)

Where:
- BaseScore = Sum of event severity weights (CRITICAL: +40, HIGH: +25, MEDIUM: +10, LOW: +5)
- AfterHoursMultiplier = 1.5x score modifier if timestamp falls between 22:00 and 06:00
- CrossChannelChainingBonus = +30 if events occur across >=2 distinct channels within 5 minutes
- Threat Tiers: 
    CRITICAL RISK (Score >= 80) | HIGH RISK (50-79) | MEDIUM RISK (20-49) | LOW RISK (< 20)"""
    story.append(Paragraph(formula_code, code_style))

    # Section 4: SIEM Integration & Audit Evidence
    story.append(Paragraph("4. SIEM Log Stream & SOC Evidence Payload", h1_style))
    story.append(Paragraph("All ingested events are written in real-time to backend/dlp_events.jsonl following SIEM-compliant JSON formatting:", body_style))

    json_code = """{
  "event_id": "8f3b1c2a-9e4f-4d12-b3e1-7c9d2a4e8f10",
  "timestamp": "2026-09-26T19:35:00Z",
  "event_type": "PROMPT_BLOCKED",
  "severity": "HIGH",
  "hostname": "analyst@aepttas.com",
  "process_name": "Google Chrome",
  "rule_id": "AI-001",
  "channel": "GenAI",
  "data_class": "CONFIDENTIAL",
  "detector": "REGEX_ENGINE",
  "destination": "ChatGPT",
  "action": "REDACT",
  "user_message": "Prompt scrubbed by AI-001: Contains restricted PII data.",
  "soc_evidence": {
    "prompt_preview": "Can you summarize SSN 987-65-4321...",
    "findings": [{"rule_id": "PII-103", "detector": "PII_US_SSN"}]
  }
}"""
    story.append(Paragraph(json_code, code_style))

    # Section 5: Verification & Launch Guide
    story.append(Paragraph("5. Master Launch & Verification Guide", h1_style))
    story.append(Paragraph("<b>Step 1: Launch Complete System:</b>", body_style))
    story.append(Paragraph("powershell -ExecutionPolicy Bypass -File .\\start_aepttas_shield.ps1", code_style))
    story.append(Paragraph("<b>Step 2: Run Integration Test Suite:</b>", body_style))
    story.append(Paragraph("powershell -ExecutionPolicy Bypass -File .\\run_all_tests.ps1", code_style))
    story.append(Paragraph("<b>Step 3: Access Web UI Dashboard:</b> Open <code>http://localhost:5173</code> in your web browser.", body_style))

    # Build Document
    doc.build(story, canvasmaker=NumberedCanvas)
    print(f"Successfully generated PDF documentation at: {output_path}")

if __name__ == "__main__":
    build_pdf()
