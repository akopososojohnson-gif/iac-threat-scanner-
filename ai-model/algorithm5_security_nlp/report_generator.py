"""
Professional PDF Report Generator
Generates executive-ready security assessment reports
"""
import os
import io
import base64
from datetime import datetime
from typing import List, Dict, Any, Optional
from dataclasses import asdict

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter, A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch, cm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak, Image, ListFlowable, ListItem, KeepTogether
)
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_JUSTIFY
from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.graphics.charts.piecharts import Pie
from reportlab.graphics.charts.barcharts import VerticalBarChart

from .security_nlp import SecurityNLP, ThreatInsight, ExecutiveSummary


class ReportGenerator:
    """
    Generates professional PDF security reports
    """
    
    # Brand colors
    COLORS = {
        'primary': colors.HexColor('#1e40af'),      # Blue
        'secondary': colors.HexColor('#7c3aed'),    # Purple
        'critical': colors.HexColor('#dc2626'),     # Red
        'high': colors.HexColor('#ea580c'),         # Orange
        'medium': colors.HexColor('#ca8a04'),       # Yellow
        'low': colors.HexColor('#16a34a'),          # Green
        'dark': colors.HexColor('#1e293b'),         # Slate
        'light': colors.HexColor('#f8fafc'),        # Light gray
        'border': colors.HexColor('#e2e8f0'),       # Border gray
    }
    
    def __init__(self):
        self.nlp = SecurityNLP()
        self.styles = self._create_styles()
    
    def _create_styles(self):
        """Create custom paragraph styles"""
        styles = getSampleStyleSheet()
        
        # Title style
        styles.add(ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontSize=28,
            textColor=self.COLORS['primary'],
            spaceAfter=30,
            alignment=TA_CENTER,
            fontName='Helvetica-Bold'
        ))
        
        # Section header
        styles.add(ParagraphStyle(
            'SectionHeader',
            parent=styles['Heading2'],
            fontSize=18,
            textColor=self.COLORS['primary'],
            spaceBefore=20,
            spaceAfter=12,
            fontName='Helvetica-Bold',
            borderPadding=(0, 0, 5, 0),
        ))
        
        # Subsection header
        styles.add(ParagraphStyle(
            'SubSection',
            parent=styles['Heading3'],
            fontSize=14,
            textColor=self.COLORS['dark'],
            spaceBefore=15,
            spaceAfter=8,
            fontName='Helvetica-Bold'
        ))
        
        # Body text (use existing BodyText if present)
        if 'BodyText' not in styles:
            styles.add(ParagraphStyle(
                'BodyText',
                parent=styles['Normal'],
                fontSize=10,
                leading=14,
                alignment=TA_JUSTIFY,
                spaceAfter=8
            ))
        
        # Critical finding
        styles.add(ParagraphStyle(
            'CriticalText',
            parent=styles['Normal'],
            fontSize=10,
            textColor=self.COLORS['critical'],
            fontName='Helvetica-Bold'
        ))
        
        # Code style
        styles.add(ParagraphStyle(
            'CodeStyle',
            parent=styles['Normal'],
            fontName='Courier',
            fontSize=8,
            leading=10,
            leftIndent=20,
            textColor=colors.HexColor('#334155')
        ))
        
        return styles
    
    def generate_report(self, findings: List[Dict], file_name: str, 
                       scan_metadata: Optional[Dict] = None) -> bytes:
        """
        Generate a complete PDF report
        
        Args:
            findings: List of security findings from analysis
            file_name: Name of the scanned file
            scan_metadata: Optional metadata about the scan
            
        Returns:
            PDF as bytes
        """
        # Process findings through NLP
        insights, executive_summary = self.nlp.analyze_findings(findings, file_name)
        
        # Create PDF buffer
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=letter,
            rightMargin=72,
            leftMargin=72,
            topMargin=72,
            bottomMargin=18
        )
        
        # Build report content
        story = []
        
        # Cover Page
        story.extend(self._build_cover_page(file_name, scan_metadata))
        story.append(PageBreak())
        
        # Executive Summary
        story.extend(self._build_executive_summary(executive_summary, insights))
        story.append(PageBreak())
        
        # Risk Overview with Charts
        story.extend(self._build_risk_overview(insights))
        story.append(PageBreak())
        
        # Detailed Findings
        story.extend(self._build_detailed_findings(insights))
        story.append(PageBreak())
        
        # Remediation Guide
        story.extend(self._build_remediation_guide(insights))
        story.append(PageBreak())
        
        # Appendices
        story.extend(self._build_appendices(insights))
        
        # Build PDF
        doc.build(story)
        pdf_bytes = buffer.getvalue()
        buffer.close()
        
        return pdf_bytes
    
    def _build_cover_page(self, file_name: str, metadata: Optional[Dict]) -> List:
        """Build the cover page"""
        elements = []
        
        # Spacer for vertical centering
        elements.append(Spacer(1, 2*inch))
        
        # Logo/Title
        elements.append(Paragraph(
            "IaC Security Assessment Report",
            self.styles['CustomTitle']
        ))
        
        elements.append(Spacer(1, 0.5*inch))
        
        # Subtitle
        elements.append(Paragraph(
            f"Infrastructure as Code Security Analysis",
            ParagraphStyle(
                'Subtitle',
                parent=self.styles['Normal'],
                fontSize=14,
                textColor=self.COLORS['secondary'],
                alignment=TA_CENTER,
                spaceAfter=30
            )
        ))
        
        # Decorative line
        elements.append(Spacer(1, 0.3*inch))
        line_drawing = Drawing(400, 3)
        line_drawing.add(Rect(0, 0, 400, 3, fillColor=self.COLORS['primary'], strokeColor=None))
        elements.append(line_drawing)
        elements.append(Spacer(1, 0.5*inch))
        
        # File info
        info_data = [
            ['Target File:', file_name],
            ['Scan Date:', datetime.now().strftime('%Y-%m-%d %H:%M UTC')],
            ['Report Generated:', datetime.now().strftime('%Y-%m-%d %H:%M')],
        ]
        
        if metadata:
            if 'scanner_version' in metadata:
                info_data.append(['Scanner Version:', metadata['scanner_version']])
            if 'scan_id' in metadata:
                info_data.append(['Scan ID:', str(metadata['scan_id'])])
        
        info_table = Table(info_data, colWidths=[2*inch, 4*inch])
        info_table.setStyle(TableStyle([
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTNAME', (1, 0), (1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 11),
            ('TEXTCOLOR', (0, 0), (-1, -1), self.COLORS['dark']),
            ('ALIGN', (0, 0), (0, -1), 'RIGHT'),
            ('ALIGN', (1, 0), (1, -1), 'LEFT'),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
            ('TOPPADDING', (0, 0), (-1, -1), 12),
        ]))
        elements.append(info_table)
        
        # Confidentiality notice
        elements.append(Spacer(1, 2*inch))
        elements.append(Paragraph(
            "<b>CONFIDENTIAL</b><br/>This report contains sensitive security information. "
            "Distribution should be limited to authorized personnel only.",
            ParagraphStyle(
                'Confidential',
                parent=self.styles['Normal'],
                fontSize=9,
                textColor=colors.HexColor('#64748b'),
                alignment=TA_CENTER
            )
        ))
        
        return elements
    
    def _build_executive_summary(self, summary: ExecutiveSummary, insights: List[ThreatInsight]) -> List:
        """Build executive summary section"""
        elements = []
        
        elements.append(Paragraph("Executive Summary", self.styles['SectionHeader']))
        
        # Risk rating box
        risk_color = self._get_severity_color(summary.overall_risk_rating)
        risk_data = [['Overall Risk Rating', summary.overall_risk_rating]]
        risk_table = Table(risk_data, colWidths=[3*inch, 2*inch])
        risk_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), risk_color),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.white),
            ('FONTNAME', (0, 0), (-1, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 14),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('PADDING', (0, 0), (-1, -1), 15),
            ('ROUNDEDCORNERS', (0, 0), (-1, -1), 8),
        ]))
        elements.append(risk_table)
        elements.append(Spacer(1, 0.3*inch))
        
        # Key findings
        elements.append(Paragraph("Key Findings", self.styles['SubSection']))
        for finding in summary.key_findings[:5]:
            elements.append(Paragraph(f"• {finding}", self.styles['BodyText']))
        
        elements.append(Spacer(1, 0.2*inch))
        
        # Assets at risk
        elements.append(Paragraph("Critical Assets at Risk", self.styles['SubSection']))
        for asset in summary.critical_assets_at_risk:
            elements.append(Paragraph(f"• {asset}", self.styles['BodyText']))
        
        elements.append(Spacer(1, 0.2*inch))
        
        # Priority actions
        elements.append(Paragraph("Recommended Priority Actions", self.styles['SubSection']))
        for i, action in enumerate(summary.recommended_priority_actions[:5], 1):
            elements.append(Paragraph(f"{i}. {action}", self.styles['BodyText']))
        
        elements.append(Spacer(1, 0.2*inch))
        
        # Compliance
        elements.append(Paragraph("Compliance Concerns", self.styles['SubSection']))
        for concern in summary.compliance_concerns:
            elements.append(Paragraph(f"• {concern}", self.styles['BodyText']))
        
        # Remediation effort
        elements.append(Spacer(1, 0.2*inch))
        elements.append(Paragraph("Estimated Remediation Effort", self.styles['SubSection']))
        elements.append(Paragraph(summary.estimated_remediation_effort, self.styles['BodyText']))
        
        return elements
    
    def _build_risk_overview(self, insights: List[ThreatInsight]) -> List:
        """Build risk overview with statistics and charts"""
        elements = []
        
        elements.append(Paragraph("Risk Overview", self.styles['SectionHeader']))
        
        # Count by severity
        severity_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
        for i in insights:
            severity_counts[i.severity] = severity_counts.get(i.severity, 0) + 1
        
        # Summary statistics table
        stats_data = [
            ['Severity', 'Count', 'Percentage'],
            ['Critical', str(severity_counts['CRITICAL']), 
             f"{severity_counts['CRITICAL']/max(len(insights),1)*100:.1f}%"],
            ['High', str(severity_counts['HIGH']),
             f"{severity_counts['HIGH']/max(len(insights),1)*100:.1f}%"],
            ['Medium', str(severity_counts['MEDIUM']),
             f"{severity_counts['MEDIUM']/max(len(insights),1)*100:.1f}%"],
            ['Low', str(severity_counts['LOW']),
             f"{severity_counts['LOW']/max(len(insights),1)*100:.1f}%"],
            ['Total', str(len(insights)), '100%'],
        ]
        
        stats_table = Table(stats_data, colWidths=[2*inch, 1.5*inch, 1.5*inch])
        stats_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), self.COLORS['primary']),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 11),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, -1), (-1, -1), 'Helvetica-Bold'),
            ('BACKGROUND', (0, 1), (-1, -2), self.COLORS['light']),
            ('GRID', (0, 0), (-1, -1), 1, self.COLORS['border']),
            ('PADDING', (0, 0), (-1, -1), 10),
            # Color code severity rows
            ('BACKGROUND', (0, 1), (-1, 1), colors.HexColor('#fef2f2')),  # Critical
            ('TEXTCOLOR', (0, 1), (0, 1), self.COLORS['critical']),
            ('BACKGROUND', (0, 2), (-1, 2), colors.HexColor('#fff7ed')),  # High
            ('TEXTCOLOR', (0, 2), (0, 2), self.COLORS['high']),
            ('BACKGROUND', (0, 3), (-1, 3), colors.HexColor('#fefce8')),  # Medium
            ('TEXTCOLOR', (0, 3), (0, 3), self.COLORS['medium']),
            ('BACKGROUND', (0, 4), (-1, 4), colors.HexColor('#f0fdf4')),  # Low
            ('TEXTCOLOR', (0, 4), (0, 4), self.COLORS['low']),
        ]))
        elements.append(stats_table)
        elements.append(Spacer(1, 0.3*inch))
        
        # Category breakdown
        elements.append(Paragraph("Findings by Category", self.styles['SubSection']))
        
        category_counts = {}
        for i in insights:
            category_counts[i.category] = category_counts.get(i.category, 0) + 1
        
        cat_data = [['Category', 'Count']]
        for cat, count in sorted(category_counts.items(), key=lambda x: -x[1]):
            cat_data.append([cat.replace('_', ' ').title(), str(count)])
        
        cat_table = Table(cat_data, colWidths=[4*inch, 1*inch])
        cat_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), self.COLORS['secondary']),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('ALIGN', (1, 0), (1, -1), 'CENTER'),
            ('GRID', (0, 0), (-1, -1), 1, self.COLORS['border']),
            ('PADDING', (0, 0), (-1, -1), 8),
            ('BACKGROUND', (0, 1), (-1, -1), self.COLORS['light']),
        ]))
        elements.append(cat_table)
        
        return elements
    
    def _build_detailed_findings(self, insights: List[ThreatInsight]) -> List:
        """Build detailed findings section"""
        elements = []
        
        elements.append(Paragraph("Detailed Findings", self.styles['SectionHeader']))
        elements.append(Paragraph(
            "This section provides comprehensive details for each identified security issue, "
            "including technical analysis, business impact, and remediation guidance.",
            self.styles['BodyText']
        ))
        elements.append(Spacer(1, 0.2*inch))
        
        # Sort by severity and CVSS score
        sorted_insights = sorted(
            insights, 
            key=lambda x: ({'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1}.get(x.severity, 0), x.cvss_score),
            reverse=True
        )
        
        for idx, insight in enumerate(sorted_insights, 1):
            finding_elements = []
            
            # Finding header with severity badge
            severity_color = self._get_severity_color(insight.severity)
            header_data = [[
                f"{idx}. {insight.title}",
                insight.severity,
                f"CVSS: {insight.cvss_score}"
            ]]
            header_table = Table(header_data, colWidths=[4*inch, 1*inch, 1*inch])
            header_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (0, 0), self.COLORS['dark']),
                ('BACKGROUND', (1, 0), (1, 0), severity_color),
                ('BACKGROUND', (2, 0), (2, 0), self.COLORS['light']),
                ('TEXTCOLOR', (0, 0), (0, 0), colors.white),
                ('TEXTCOLOR', (1, 0), (1, 0), colors.white),
                ('TEXTCOLOR', (2, 0), (2, 0), self.COLORS['dark']),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, 0), 11),
                ('ALIGN', (0, 0), (0, 0), 'LEFT'),
                ('ALIGN', (1, 0), (2, 0), 'CENTER'),
                ('PADDING', (0, 0), (-1, 0), 10),
                ('ROUNDEDCORNERS', (0, 0), (-1, 0), 5),
            ]))
            finding_elements.append(header_table)
            finding_elements.append(Spacer(1, 0.1*inch))
            
            # Description
            finding_elements.append(Paragraph("<b>Description</b>", self.styles['SubSection']))
            finding_elements.append(Paragraph(insight.description, self.styles['BodyText']))
            
            # Technical Analysis
            finding_elements.append(Paragraph("<b>Technical Analysis</b>", self.styles['SubSection']))
            finding_elements.append(Paragraph(insight.technical_analysis, self.styles['BodyText']))
            
            # Business Impact
            finding_elements.append(Paragraph("<b>Business Impact</b>", self.styles['SubSection']))
            finding_elements.append(Paragraph(insight.business_impact, self.styles['BodyText']))
            
            # Remediation Steps
            finding_elements.append(Paragraph("<b>Remediation Steps</b>", self.styles['SubSection']))
            for step in insight.remediation_steps:
                finding_elements.append(Paragraph(f"• {step}", self.styles['BodyText']))
            
            # Code Example
            if insight.code_example:
                finding_elements.append(Paragraph("<b>Code Example</b>", self.styles['SubSection']))
                finding_elements.append(Paragraph(insight.code_example, self.styles['CodeStyle']))
            
            # References
            if insight.references:
                finding_elements.append(Paragraph("<b>References</b>", self.styles['SubSection']))
                for ref in insight.references:
                    finding_elements.append(Paragraph(f"• {ref}", self.styles['BodyText']))
            
            # Keep finding together as much as possible
            elements.append(KeepTogether(finding_elements))
            elements.append(Spacer(1, 0.2*inch))
        
        return elements
    
    def _build_remediation_guide(self, insights: List[ThreatInsight]) -> List:
        """Build prioritized remediation guide"""
        elements = []
        
        elements.append(Paragraph("Remediation Guide", self.styles['SectionHeader']))
        elements.append(Paragraph(
            "This section provides a prioritized action plan for addressing identified vulnerabilities. "
            "Items are organized by severity and ease of remediation.",
            self.styles['BodyText']
        ))
        elements.append(Spacer(1, 0.2*inch))
        
        # Group by severity
        by_severity = {}
        for i in insights:
            by_severity.setdefault(i.severity, []).append(i)
        
        # Critical actions
        if 'CRITICAL' in by_severity:
            elements.append(Paragraph("Immediate Actions (Critical)", self.styles['SubSection']))
            for insight in by_severity['CRITICAL']:
                elements.append(self._create_action_box(insight))
        
        # High priority
        if 'HIGH' in by_severity:
            elements.append(Paragraph("High Priority Actions", self.styles['SubSection']))
            for insight in by_severity['HIGH']:
                elements.append(self._create_action_box(insight))
        
        # Medium priority
        if 'MEDIUM' in by_severity:
            elements.append(Paragraph("Medium Priority Actions", self.styles['SubSection']))
            for insight in by_severity['MEDIUM'][:5]:  # Limit to top 5
                elements.append(self._create_action_box(insight))
        
        return elements
    
    def _create_action_box(self, insight: ThreatInsight) -> Table:
        """Create a compact action box for remediation guide"""
        data = [
            [f"{insight.id}: {insight.title}"],
            [f"Action: {insight.remediation_steps[0] if insight.remediation_steps else 'Review and remediate'}"]
        ]
        
        table = Table(data, colWidths=[6*inch])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), self.COLORS['light']),
            ('BACKGROUND', (0, 1), (-1, 1), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTNAME', (0, 1), (-1, 1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 9),
            ('GRID', (0, 0), (-1, -1), 1, self.COLORS['border']),
            ('PADDING', (0, 0), (-1, -1), 8),
        ]))
        return table
    
    def _build_appendices(self, insights: List[ThreatInsight]) -> List:
        """Build appendices section"""
        elements = []
        
        elements.append(Paragraph("Appendices", self.styles['SectionHeader']))
        
        # CWE Reference
        elements.append(Paragraph("A. CWE Reference", self.styles['SubSection']))
        elements.append(Paragraph(
            "Common Weakness Enumeration (CWE) is a community-developed list of software weakness types. "
            "This assessment references the following CWEs:",
            self.styles['BodyText']
        ))
        
        cwe_list = set(i.cwe_id for i in insights if i.cwe_id)
        for cwe in sorted(cwe_list):
            cwe_info = self.nlp.CWE_DATABASE.get(cwe, {})
            name = cwe_info.get('name', 'Unknown')
            elements.append(Paragraph(f"• <b>{cwe}</b>: {name}", self.styles['BodyText']))
        
        # Severity Definitions
        elements.append(Spacer(1, 0.2*inch))
        elements.append(Paragraph("B. Severity Definitions", self.styles['SubSection']))
        
        severity_defs = [
            ("Critical", "Immediate threat to production systems. Exploitation could result in complete system compromise or data breach."),
            ("High", "Significant security risk. Should be remediated within 30 days."),
            ("Medium", "Moderate security concern. Should be addressed within 90 days."),
            ("Low", "Minor security issue. Should be fixed as part of regular maintenance."),
        ]
        
        for sev, desc in severity_defs:
            elements.append(Paragraph(f"<b>{sev}</b>: {desc}", self.styles['BodyText']))
        
        # Methodology
        elements.append(Spacer(1, 0.2*inch))
        elements.append(Paragraph("C. Assessment Methodology", self.styles['SubSection']))
        elements.append(Paragraph(
            "This security assessment was performed using automated static analysis of Infrastructure as Code (IaC) configurations. "
            "The analysis includes:",
            self.styles['BodyText']
        ))
        
        methodology = [
            "YAML/JSON parsing and structural validation",
            "Dependency graph construction for service relationships",
            "Pattern-based secret detection",
            "Rule-based security analysis against industry standards (CWE, OWASP)",
            "Risk scoring using CVSS-inspired methodology",
            "NLP-enhanced report generation with contextual mitigations"
        ]
        
        for item in methodology:
            elements.append(Paragraph(f"• {item}", self.styles['BodyText']))
        
        return elements
    
    def _get_severity_color(self, severity: str) -> colors.Color:
        """Get color for severity level"""
        return {
            'CRITICAL': self.COLORS['critical'],
            'HIGH': self.COLORS['high'],
            'MEDIUM': self.COLORS['medium'],
            'LOW': self.COLORS['low'],
        }.get(severity, self.COLORS['dark'])
    
    def generate_json_report(self, findings: List[Dict], file_name: str) -> Dict:
        """Generate a structured JSON report for API consumption"""
        insights, executive_summary = self.nlp.analyze_findings(findings, file_name)
        
        return {
            'report_metadata': {
                'generated_at': datetime.now().isoformat(),
                'file_name': file_name,
                'scanner_version': '1.0.0',
                'report_format': 'json'
            },
            'executive_summary': {
                'overall_risk_rating': executive_summary.overall_risk_rating,
                'key_findings': executive_summary.key_findings,
                'critical_assets_at_risk': executive_summary.critical_assets_at_risk,
                'recommended_priority_actions': executive_summary.recommended_priority_actions,
                'compliance_concerns': executive_summary.compliance_concerns,
                'estimated_remediation_effort': executive_summary.estimated_remediation_effort
            },
            'findings': [
                {
                    'id': i.id,
                    'severity': i.severity,
                    'category': i.category,
                    'title': i.title,
                    'description': i.description,
                    'technical_analysis': i.technical_analysis,
                    'business_impact': i.business_impact,
                    'remediation_steps': i.remediation_steps,
                    'code_example': i.code_example,
                    'references': i.references,
                    'cvss_score': i.cvss_score
                }
                for i in insights
            ]
        }
