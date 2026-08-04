import io
from datetime import datetime
from typing import List, Dict
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, HRFlowable
from reportlab.lib.units import inch
import html

class PDFReporter:
    def __init__(self):
        self.styles = getSampleStyleSheet()
        self._setup_custom_styles()

    def _setup_custom_styles(self):
        """Setup professional audit report styles"""
        # Elite Brand Style
        self.primary_blue = colors.HexColor("#38bdf8")
        self.slate_900 = colors.HexColor("#0f172a")
        self.slate_700 = colors.HexColor("#334155")
        self.slate_500 = colors.HexColor("#64748b")
        self.border_color = colors.HexColor("#e2e8f0")

        self.styles.add(ParagraphStyle(
            name='AuditHeader',
            fontSize=28,
            textColor=self.slate_900,
            spaceAfter=15,
            alignment=1,
            fontName='Helvetica-Bold'
        ))
        
        self.styles.add(ParagraphStyle(
            name='AuditSubHeader',
            fontSize=16,
            textColor=self.primary_blue,
            spaceAfter=30,
            alignment=1,
            fontName='Helvetica-Bold'
        ))

        self.styles.add(ParagraphStyle(
            name='SectionHeader',
            fontSize=14,
            textColor=self.slate_900,
            spaceBefore=25,
            spaceAfter=12,
            fontName='Helvetica-Bold',
            borderPadding=8,
            borderWidth=0,
            backColor=colors.HexColor("#f8fafc")
        ))

        # Content Style with Word Wrap
        self.styles.add(ParagraphStyle(
            name='FindingContent',
            fontSize=9,
            textColor=self.slate_900,
            leading=12,
            wordWrap='LTR', # Left to Right
        ))

        self.styles.add(ParagraphStyle(
            name='FindingTitle',
            fontSize=11,
            fontName='Helvetica-Bold',
            textColor=self.slate_900,
            spaceBefore=15,
            spaceAfter=5,
            wordWrap='LTR'
        ))
        
        self.styles.add(ParagraphStyle(
            name='SmallMuted',
            fontSize=8,
            textColor=self.slate_500,
            alignment=1,
            wordWrap='LTR'
        ))

    def generate_security_report(self, issues: List[Dict], risk_summary: Dict) -> io.BytesIO:
        """Generate a consultant-grade security audit report PDF"""
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(
            buffer, 
            pagesize=A4, 
            rightMargin=inch*0.5, 
            leftMargin=inch*0.5, 
            topMargin=inch*0.5, 
            bottomMargin=inch*0.75
        )
        
        elements = []
        
        # --- 1. PREMIUM COVER PAGE ---
        elements.append(Spacer(1, 2.5 * inch))
        elements.append(Paragraph("SECURITY POSTURE AUDIT", self.styles['AuditHeader']))
        elements.append(Paragraph("STRATEGIC INFRASTRUCTURE REVIEW", self.styles['AuditSubHeader']))
        
        elements.append(Spacer(1, 0.5 * inch))
        elements.append(HRFlowable(width="60%", thickness=2, color=self.primary_blue))
        elements.append(Spacer(1, 1 * inch))
        
        cover_meta = [
            ["Report ID", f"SR-{datetime.now().strftime('%Y%m%d%H%M')}"],
            ["Audit Period", datetime.now().strftime('%B %d, %Y')],
            ["Classification", "HIGHLY CONFIDENTIAL"],
            ["Prepared By", "Smart Audit Intelligence System"]
        ]
        
        meta_table = Table(cover_meta, colWidths=[2 * inch, 3.5 * inch])
        meta_table.setStyle(TableStyle([
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('TEXTCOLOR', (0, 0), (0, -1), self.slate_700),
            ('TEXTCOLOR', (1, 0), (1, -1), self.slate_900),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 10)
        ]))
        elements.append(meta_table)
        
        elements.append(Spacer(1, 2 * inch))
        elements.append(Paragraph("© 2026 Smart Audit Tool. All Rights Reserved. Proprietary and Confidential.", self.styles['SmallMuted']))
        elements.append(PageBreak())
        
        # --- 2. EXECUTIVE DECISION DASHBOARD ---
        elements.append(Paragraph("1. EXECUTIVE OVERVIEW", self.styles['SectionHeader']))
        elements.append(Spacer(1, 10))
        elements.append(Paragraph(
            "This report summarizes the results of the automated security scan and authenticated infrastructure audit. "
            "Foundations of the risk assessment are built on multi-vector analysis including NVD vulnerability matching and baseline configuration checks."
        , self.styles['Normal']))
        elements.append(Spacer(1, 20))
        
        # Stylized Risk Score Card
        risk_level = risk_summary.get("risk_level", "UNKNOWN").upper()
        risk_color = self._get_risk_color(risk_level)
        
        # Use a style with center alignment explicitly
        centered_style = self.styles['Normal']
        centered_style.alignment = 1 # Center
        
        risk_style = ParagraphStyle(
            name='RiskScore',
            parent=self.styles['Normal'],
            fontSize=32,
            leading=40,
            alignment=1,
            fontName='Helvetica-Bold',
        )
        score_style = ParagraphStyle(
            name='ScoreLabel',
            parent=self.styles['Normal'],
            fontSize=12,
            leading=16,
            alignment=1,
            fontName='Helvetica-Bold',
        )

        score_data = [
            [Paragraph(f"<font color={self.slate_500} size=10>OVERALL RISK POSTURE</font>", centered_style), ""],
            [Paragraph(f"<font color={risk_color}>{risk_level}</font>", risk_style),
             Paragraph(f"SECURITY SCORE: {risk_summary.get('risk_score', 0)}", score_style)]
        ]
        score_table = Table(score_data, colWidths=[3.5 * inch, 3.5 * inch]) # Balanced columns
        score_table.setStyle(TableStyle([
            ('SPAN', (0, 0), (1, 0)),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('LEFTPADDING', (0, 0), (-1, -1), 20),
            ('RIGHTPADDING', (0, 0), (-1, -1), 20),
            ('BOX', (0, 0), (-1, -1), 1.2, self.border_color),
            ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor("#ffffff")),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 20),
            ('TOPPADDING', (0, 0), (-1, -1), 20)
        ]))
        elements.append(score_table)
        elements.append(Spacer(1, 30))
        
        # Key Metrics Table
        metrics_data = [
            ["SEVERITY", "FINDINGS", "DESCRIPTION"],
            ["CRITICAL", str(risk_summary.get("critical_issues", 0)), "Immediate systemic risk. Requires active remediation within 24 hours."],
            ["HIGH", str(risk_summary.get("high_issues", 0)), "Significant technical vulnerability. Patch within 72 hours."],
            ["MEDIUM / LOW", str(risk_summary.get("medium_issues", 0) + risk_summary.get("low_issues", 0)), "Baseline drift or minor debt. Remediate during maintenance cycles."]
        ]
        
        metrics_table = Table(metrics_data, colWidths=[1.5 * inch, 1 * inch, 4.5 * inch]) # Total 7.0in
        metrics_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), self.slate_900),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, -1), 'Helvetica'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 9),
            ('ALIGN', (0, 0), (1, -1), 'CENTER'),
            ('ALIGN', (2, 0), (2, -1), 'LEFT'),
            ('GRID', (0, 0), (-1, -1), 0.5, self.border_color),
            ('PADDING', (0, 0), (-1, -1), 10),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        elements.append(metrics_table)
        elements.append(Spacer(1, 25))
        
        # --- 3. DETAILED FINDINGS ---
        def _escape_markup(text: str) -> str:
            return html.escape(str(text) or "").replace('\\n', '<br/>')

        elements.append(PageBreak())
        elements.append(Paragraph("2. DETAILED FINDINGS & REMEDIATION", self.styles['SectionHeader']))
        
        if not issues:
            elements.append(Spacer(1, 20))
            elements.append(Paragraph("SYSTEM STATUS: SECURE. No major findings were identified during this scan cycle.", self.styles['Normal']))
        else:
            for i, issue in enumerate(issues):
                elements.append(Paragraph(f"FINDING {i+1}: {_escape_markup(issue['title'])}", self.styles['FindingTitle']))
                
                # Split recommendation into tiers for professional layout
                rec_text = issue.get('recommendation', '')
                immediate = "No immediate mitigation specified."
                strategic = "No strategic remediation specified."
                
                if "[Immediate:]" in rec_text:
                    parts = rec_text.split("[Strategic:]")
                    immediate = parts[0].replace("[Immediate:]", "").strip()
                    if len(parts) > 1:
                        strategic = parts[1].strip()
                else:
                    immediate = rec_text

                finding_table_data = [
                    ["SEVERITY", Paragraph(f"<b><font color={self._get_severity_color(issue['severity'])}>{issue['severity'].upper()}</font></b>", self.styles['FindingContent'])],
                    ["TARGET", Paragraph(_escape_markup(issue['host']), self.styles['FindingContent'])],
                    ["COMPLIANCE", Paragraph(_escape_markup(" | ".join(issue.get('compliance_labels', ['Non-standard']))), self.styles['FindingContent'])],
                    ["IMPACT", Paragraph(_escape_markup(issue['description']), self.styles['FindingContent'])],
                    ["MITIGATION", Paragraph(f"<b>IMMEDIATE:</b><br/>{_escape_markup(immediate)}", self.styles['FindingContent'])],
                    ["STRATEGY", Paragraph(f"<b>STRATEGIC:</b><br/>{_escape_markup(strategic)}", self.styles['FindingContent'])]
                ]
                
                ft = Table(finding_table_data, colWidths=[1.5 * inch, 5.5 * inch], repeatRows=0) # Total 7.0in
                ft.setStyle(TableStyle([
                    ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                    ('BACKGROUND', (0, 0), (0, -1), colors.HexColor("#f8fafc")),
                    ('GRID', (0, 0), (-1, -1), 0.5, self.border_color),
                    ('PADDING', (0, 0), (-1, -1), 8),
                    ('ALIGN', (0, 0), (0, -1), 'LEFT'),
                ]))
                # Ensure the table can split across pages if a finding is long
                elements.append(ft)
                elements.append(Spacer(1, 15))
        
        # --- 4. METHODOLOGY & SCOPE ---
        elements.append(Spacer(1, 0.5 * inch))
        elements.append(HRFlowable(width="100%", thickness=0.5, color=self.border_color))
        elements.append(Spacer(1, 10))
        elements.append(Paragraph("AUDIT METHODOLOGY", self.styles['Normal']))
        elements.append(Paragraph(
            "The scans performed by the Smart Audit Tool utilize advanced passive and active discovery techniques. "
            "Network-layer findings are derived from TCP/UDP port states, service version banners, and encrypted protocol handshakes. "
            "Host-layer findings utilize authenticated SSH/WinRM automation to inspect system primitives, registry keys, and process health. "
            "Vulnerability matching is performed against the NIST NVD database with current enrichment."
        , self.styles['SmallMuted']))

        # Build doc with a header/footer if possible, or just build
        try:
            doc.build(elements)
        except Exception as e:
            # Fallback if content is still too complex for reportlab layout engine
            print(f"PDF generation error: {e}")
            doc.build([Paragraph("Error generating high-fidelity report. Please contact system administrator.", self.styles['Normal'])])
        
        buffer.seek(0)
        return buffer

    def _get_risk_color(self, level: str):
        level = level.upper()
        if level == "CRITICAL": return colors.HexColor("#dc2626") # Deep Red
        if level == "HIGH": return colors.HexColor("#ea580c") # Orange
        if level == "MEDIUM": return colors.HexColor("#2563eb") # Blue
        return colors.HexColor("#16a34a") # Green

    def _get_severity_color(self, severity: str):
        severity = severity.lower()
        if severity == "critical": return colors.HexColor("#dc2626")
        if severity == "high": return colors.HexColor("#ea580c")
        if severity == "medium": return colors.HexColor("#2563eb")
        return colors.HexColor("#64748b") # Muted Slate
