# Algorithm 5: Security NLP for Intelligent Report Generation

## Overview

This algorithm provides Natural Language Processing (NLP) capabilities for understanding security findings and generating professional PDF reports with intelligent mitigations.

## Features

### 1. Security NLP Engine (`security_nlp.py`)

- **Threat Analysis**: Analyzes security findings and generates enhanced insights
- **CWE Enrichment**: Enriches findings with CWE (Common Weakness Enumeration) context
- **Business Impact Analysis**: Translates technical findings into business impact
- **Intelligent Remediation**: Generates context-aware remediation steps
- **Code Examples**: Provides before/after code examples for fixes
- **Executive Summary**: Generates high-level summaries for stakeholders

### 2. PDF Report Generator (`report_generator.py`)

- **Professional Formatting**: Executive-ready PDF reports
- **Visual Charts**: Risk distribution and statistics
- **Structured Sections**:
  - Cover Page
  - Executive Summary
  - Risk Overview
  - Detailed Findings
  - Remediation Guide
  - Appendices

## Components

### SecurityNLP Class

```python
nlp = SecurityNLP()
insights, summary = nlp.analyze_findings(findings, file_name)
```

**Key Methods:**
- `analyze_findings()` - Main entry point for analysis
- `generate_natural_language_summary()` - Human-readable summary

### ReportGenerator Class

```python
generator = ReportGenerator()
pdf_bytes = generator.generate_report(findings, file_name, metadata)
json_report = generator.generate_json_report(findings, file_name)
```

**Output Formats:**
- PDF (professional report)
- JSON (structured data for APIs)

## Report Sections

### 1. Cover Page
- Report title and branding
- Target file information
- Scan metadata
- Confidentiality notice

### 2. Executive Summary
- Overall risk rating
- Key findings
- Critical assets at risk
- Priority actions
- Compliance concerns
- Remediation effort estimate

### 3. Risk Overview
- Severity distribution table
- Category breakdown
- Statistics visualization

### 4. Detailed Findings
For each finding:
- Description
- Technical analysis
- Business impact
- Remediation steps
- Code examples
- References

### 5. Remediation Guide
- Prioritized action plan
- Grouped by severity
- Quick reference format

### 6. Appendices
- CWE reference
- Severity definitions
- Assessment methodology

## Installation

```bash
pip install reportlab
```

## Usage Example

```python
from algorithm5_security_nlp import SecurityNLP, ReportGenerator

# Analyze findings
nlp = SecurityNLP()
insights, summary = nlp.analyze_findings(findings, "docker-compose.yml")

# Generate PDF report
generator = ReportGenerator()
pdf_bytes = generator.generate_report(
    findings, 
    "docker-compose.yml",
    metadata={"scanner_version": "1.0.0"}
)

# Save to file
with open("security_report.pdf", "wb") as f:
    f.write(pdf_bytes)
```

## Data Classes

### ThreatInsight
```python
@dataclass
class ThreatInsight:
    id: str
    severity: str
    category: str
    title: str
    description: str
    technical_analysis: str
    business_impact: str
    remediation_steps: List[str]
    code_example: str
    references: List[str]
    cvss_score: float
```

### ExecutiveSummary
```python
@dataclass
class ExecutiveSummary:
    overall_risk_rating: str
    key_findings: List[str]
    critical_assets_at_risk: List[str]
    recommended_priority_actions: List[str]
    compliance_concerns: List[str]
    estimated_remediation_effort: str
```

## CWE Database

The NLP engine includes a comprehensive CWE database covering:
- CWE-250: Execution with Unnecessary Privileges
- CWE-260: Password in Configuration File
- CWE-311: Missing Encryption of Sensitive Data
- CWE-319: Cleartext Transmission
- CWE-798: Use of Hard-coded Credentials
- CWE-829: Untrusted Control Sphere
- CWE-1104: Unmaintained Third Party Components
- And more...

## Category Impacts

### Privilege Escalation
- Immediate: Container escape possible
- Long-term: Host compromise
- Business: Data breach, regulatory violations

### Credential Exposure
- Immediate: Unauthorized access
- Long-term: Persistent threats
- Business: Data theft, reputation damage

### Information Disclosure
- Immediate: Sensitive data exposed
- Long-term: Intelligence for attacks
- Business: IP theft, privacy violations

### Denial of Service
- Immediate: Service unavailability
- Long-term: Recurring outages
- Business: Revenue loss, SLA breaches

### Supply Chain
- Immediate: Vulnerable dependencies
- Long-term: Compromised builds
- Business: Widespread compromise

## Report Styling

### Colors
- Primary: Blue (#1e40af)
- Secondary: Purple (#7c3aed)
- Critical: Red (#dc2626)
- High: Orange (#ea580c)
- Medium: Yellow (#ca8a04)
- Low: Green (#16a34a)

### Typography
- Title: 28pt Helvetica Bold
- Section Headers: 18pt Helvetica Bold
- Subsections: 14pt Helvetica Bold
- Body: 10pt Helvetica
- Code: 8pt Courier

## Future Enhancements

1. **ML-based NLP**: Integrate transformer models for more sophisticated analysis
2. **Custom Templates**: Allow custom report templates
3. **Multi-language**: Support for multiple languages
4. **Interactive Reports**: HTML reports with interactive elements
5. **SARIF Export**: Standard SARIF format for CI/CD integration
