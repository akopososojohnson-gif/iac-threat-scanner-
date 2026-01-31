"""
Security NLP Engine
Analyzes security findings and generates intelligent insights
"""
import json
import re
from typing import List, Dict, Any, Tuple, Optional
from dataclasses import dataclass
from collections import Counter


@dataclass
class ThreatInsight:
    """Enhanced threat analysis with NLP-generated insights"""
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
    cwe_id: Optional[str] = None


@dataclass
class ExecutiveSummary:
    """High-level summary for stakeholders"""
    overall_risk_rating: str
    key_findings: List[str]
    critical_assets_at_risk: List[str]
    recommended_priority_actions: List[str]
    compliance_concerns: List[str]
    estimated_remediation_effort: str


class SecurityNLP:
    """
    NLP-powered security analysis engine
    Uses pattern matching and rule-based NLP to enhance findings
    """
    
    # CWE descriptions for context enrichment
    CWE_DATABASE = {
        'CWE-250': {
            'name': 'Execution with Unnecessary Privileges',
            'impact': 'Attackers can gain full control of the host system',
            'context': 'Containers running with elevated privileges bypass security controls'
        },
        'CWE-260': {
            'name': 'Password in Configuration File',
            'impact': 'Credentials exposed in version control or logs',
            'context': 'Hardcoded passwords can be discovered by anyone with file access'
        },
        'CWE-311': {
            'name': 'Missing Encryption of Sensitive Data',
            'impact': 'Sensitive data readable by unauthorized parties',
            'context': 'Data at rest or in transit is not protected'
        },
        'CWE-319': {
            'name': 'Cleartext Transmission of Sensitive Information',
            'impact': 'Data intercepted during network transmission',
            'context': 'Network sniffing can reveal sensitive information'
        },
        'CWE-326': {
            'name': 'Inadequate Encryption Strength',
            'impact': 'Encrypted data can be decrypted by attackers',
            'context': 'Weak cryptographic algorithms or key lengths'
        },
        'CWE-502': {
            'name': 'Deserialization of Untrusted Data',
            'impact': 'Remote code execution possible',
            'context': 'Untrusted data processed without validation'
        },
        'CWE-798': {
            'name': 'Use of Hard-coded Credentials',
            'impact': 'Unauthorized access using discovered credentials',
            'context': 'Credentials embedded in source code or config'
        },
        'CWE-829': {
            'name': 'Inclusion of Functionality from Untrusted Control Sphere',
            'impact': 'Supply chain compromise',
            'context': 'External dependencies may contain malicious code'
        },
        'CWE-1104': {
            'name': 'Use of Unmaintained Third Party Components',
            'impact': 'Known vulnerabilities in dependencies',
            'context': 'Outdated components with unpatched security flaws'
        },
        'CWE-489': {
            'name': 'Active Debug Code',
            'impact': 'Information disclosure through debug endpoints',
            'context': 'Debug features enabled in production'
        },
        'CWE-538': {
            'name': 'Insertion of Sensitive Information into Externally-Accessible File or Directory',
            'impact': 'Source code or sensitive files exposed',
            'context': 'File system permissions allow unauthorized access'
        },
        'CWE-770': {
            'name': 'Allocation of Resources Without Limits or Throttling',
            'impact': 'Denial of service through resource exhaustion',
            'context': 'No protection against resource abuse'
        },
        'CWE-419': {
            'name': 'Unprotected Primary Channel',
            'impact': 'Unauthorized administrative access',
            'context': 'Management interfaces exposed without protection'
        },
        'CWE-284': {
            'name': 'Improper Access Control',
            'impact': 'Unauthorized cross-service communication',
            'context': 'Services can communicate without restrictions'
        },
    }
    
    # Category-specific impact descriptions
    CATEGORY_IMPACTS = {
        'privilege_escalation': {
            'immediate': 'Attackers can break out of container isolation',
            'long_term': 'Complete host compromise and lateral movement',
            'business': 'Data breach, system takeover, regulatory violations'
        },
        'credential_exposure': {
            'immediate': 'Unauthorized access using exposed credentials',
            'long_term': 'Persistent access, data exfiltration',
            'business': 'Data theft, unauthorized transactions, reputation damage'
        },
        'information_disclosure': {
            'immediate': 'Sensitive information exposed to attackers',
            'long_term': 'Intelligence gathering for targeted attacks',
            'business': 'IP theft, competitive disadvantage, privacy violations'
        },
        'denial_of_service': {
            'immediate': 'Service unavailability',
            'long_term': 'Recurring outages, resource exhaustion',
            'business': 'Revenue loss, customer dissatisfaction, SLA breaches'
        },
        'supply_chain': {
            'immediate': 'Vulnerable or malicious dependencies',
            'long_term': 'Compromised builds, backdoored deployments',
            'business': 'Widespread compromise, trust erosion'
        },
        'sql_injection': {
            'immediate': 'Database manipulation or extraction',
            'long_term': 'Complete database compromise',
            'business': 'Data breach, regulatory fines'
        }
    }
    
    # Remediation templates by category
    REMEDIATION_TEMPLATES = {
        'privilege_escalation': [
            "Remove 'privileged: true' from the container configuration",
            "Run containers with specific capabilities using 'cap_add' only when necessary",
            "Implement user namespace remapping for additional isolation",
            "Use seccomp and AppArmor/SELinux profiles to restrict container capabilities"
        ],
        'credential_exposure': [
            "Move sensitive values to Docker secrets or external vaults (HashiCorp Vault, AWS Secrets Manager)",
            "Use environment variable files (.env) that are not committed to version control",
            "Implement secret rotation policies and avoid hardcoded credentials",
            "Use runtime secret injection through orchestration platforms"
        ],
        'information_disclosure': [
            "Restrict port bindings to localhost (127.0.0.1) where external access is not required",
            "Implement network policies to segment service communication",
            "Remove debug endpoints and disable verbose error messages in production",
            "Use TLS for all inter-service communication"
        ],
        'denial_of_service': [
            "Define resource limits (CPU, memory) for all containers",
            "Implement rate limiting at the application and network levels",
            "Use horizontal pod autoscaling to handle traffic spikes",
            "Configure circuit breakers for external service calls"
        ],
        'supply_chain': [
            "Pin image versions to specific digests (SHA256) rather than tags",
            "Use private registries with image signing (Notary, Cosign)",
            "Implement continuous vulnerability scanning in CI/CD pipeline",
            "Maintain a software bill of materials (SBOM) for all dependencies"
        ],
        'sql_injection': [
            "Use parameterized queries and prepared statements",
            "Implement input validation and sanitization",
            "Apply principle of least privilege to database accounts",
            "Use ORM frameworks that prevent SQL injection"
        ]
    }
    
    # Code examples for common fixes
    CODE_EXAMPLES = {
        'RULE-001': {
            'before': '''services:
  app:
    image: myapp:latest
    privileged: true  # DANGEROUS!''',
            'after': '''services:
  app:
    image: myapp:latest
    # Remove privileged mode
    # Add only required capabilities
    cap_add:
      - NET_BIND_SERVICE'''
        },
        'RULE-002': {
            'before': '''services:
  app:
    image: myapp:latest
    # No user specified - runs as root''',
            'after': '''services:
  app:
    image: myapp:latest
    user: "1000:1000"  # Run as non-root user'''
        },
        'RULE-008': {
            'before': '''services:
  db:
    image: postgres:14
    environment:
      POSTGRES_PASSWORD: mysecretpassword123  # Hardcoded!''',
            'after': '''services:
  db:
    image: postgres:14
    environment:
      POSTGRES_PASSWORD_FILE: /run/secrets/db_password
    secrets:
      - db_password

secrets:
  db_password:
    file: ./secrets/db_password.txt'''
        },
        'RULE-009': {
            'before': '''services:
  app:
    image: myapp:latest
    # No resource limits defined''',
            'after': '''services:
  app:
    image: myapp:latest
    deploy:
      resources:
        limits:
          cpus: '0.5'
          memory: 512M
        reservations:
          cpus: '0.25'
          memory: 256M'''
        },
        'RULE-011': {
            'before': '''services:
  app:
    image: node:latest  # Non-deterministic''',
            'after': '''services:
  app:
    image: node:18.17.0-alpine3.18  # Specific version'''
        },
        'default': {
            'before': '''# Review the finding and apply security best practices''',
            'after': '''# Implement the recommended remediation steps'''
        }
    }
    
    def __init__(self):
        self.insights_cache = {}
    
    def analyze_findings(self, findings: List[Dict], file_name: str) -> Tuple[List[ThreatInsight], ExecutiveSummary]:
        """
        Main entry point: analyze all findings and generate insights
        """
        insights = []
        
        for finding in findings:
            insight = self._generate_insight(finding)
            insights.append(insight)
        
        # Generate executive summary
        summary = self._generate_executive_summary(insights, file_name)
        
        return insights, summary
    
    def _generate_insight(self, finding: Dict) -> ThreatInsight:
        """Generate enhanced insight for a single finding"""
        rule_id = finding.get('id', 'UNKNOWN')
        cwe_id = finding.get('cwe_id', '')
        category = finding.get('category', 'unknown')
        
        # Get CWE context
        cwe_info = self.CWE_DATABASE.get(cwe_id, {})
        
        # Generate technical analysis
        technical_analysis = self._generate_technical_analysis(finding, cwe_info)
        
        # Generate business impact
        business_impact = self._generate_business_impact(category, cwe_info)
        
        # Generate remediation steps
        remediation_steps = self._generate_remediation(finding, category)
        
        # Get code example
        code_example = self._get_code_example(rule_id)
        
        # Generate references
        references = self._generate_references(cwe_id, category)
        
        return ThreatInsight(
            id=rule_id,
            severity=finding.get('severity', 'LOW'),
            category=category,
            title=finding.get('title', 'Unknown Issue'),
            description=finding.get('description', ''),
            technical_analysis=technical_analysis,
            business_impact=business_impact,
            remediation_steps=remediation_steps,
            code_example=code_example,
            references=references,
            cvss_score=finding.get('cvss_score', 0.0),
            cwe_id=cwe_id
        )
    
    def _generate_technical_analysis(self, finding: Dict, cwe_info: Dict) -> str:
        """Generate detailed technical explanation"""
        category = finding.get('category', 'unknown')
        description = finding.get('description', '')
        
        analysis_parts = []
        
        # Base description
        analysis_parts.append(description)
        
        # Add CWE context if available
        if cwe_info:
            analysis_parts.append(f"\n\nThis issue falls under {cwe_info.get('name', 'a security weakness')}. "
                                f"{cwe_info.get('context', '')}")
        
        # Add category-specific technical context
        category_impacts = self.CATEGORY_IMPACTS.get(category, {})
        if category_impacts:
            analysis_parts.append(f"\n\nTechnical Impact: {category_impacts.get('immediate', '')}")
        
        return ' '.join(analysis_parts)
    
    def _generate_business_impact(self, category: str, cwe_info: Dict) -> str:
        """Generate business-focused impact statement"""
        category_impacts = self.CATEGORY_IMPACTS.get(category, {})
        
        impacts = []
        
        if category_impacts.get('business'):
            impacts.append(f"Business Impact: {category_impacts['business']}")
        
        if category_impacts.get('long_term'):
            impacts.append(f"Long-term Risk: {category_impacts['long_term']}")
        
        if cwe_info.get('impact'):
            impacts.append(f"Security Impact: {cwe_info['impact']}")
        
        return ' '.join(impacts) if impacts else "This vulnerability may expose the application to security risks."
    
    def _generate_remediation(self, finding: Dict, category: str) -> List[str]:
        """Generate specific remediation steps"""
        # Start with existing remediation if available
        existing = finding.get('remediation', '')
        steps = []
        
        if existing:
            steps.append(existing)
        
        # Add category-specific templates
        templates = self.REMEDIATION_TEMPLATES.get(category, [])
        steps.extend(templates[:3])  # Add up to 3 template steps
        
        return steps if steps else ["Review the finding and apply appropriate security controls"]
    
    def _get_code_example(self, rule_id: str) -> str:
        """Get before/after code example"""
        example = self.CODE_EXAMPLES.get(rule_id, self.CODE_EXAMPLES['default'])
        
        return f"""# BEFORE (Vulnerable):
{example['before']}

# AFTER (Secure):
{example['after']}"""
    
    def _generate_references(self, cwe_id: str, category: str) -> List[str]:
        """Generate reference links"""
        references = []
        
        if cwe_id:
            references.append(f"https://cwe.mitre.org/data/definitions/{cwe_id.replace('CWE-', '')}.html")
        
        # Category-specific references
        category_refs = {
            'privilege_escalation': [
                "https://docs.docker.com/engine/security/seccomp/",
                "https://kubernetes.io/docs/tasks/configure-pod-container/security-context/"
            ],
            'credential_exposure': [
                "https://docs.docker.com/engine/swarm/secrets/",
                "https://www.vaultproject.io/docs"
            ],
            'information_disclosure': [
                "https://cheatsheetseries.owasp.org/cheatsheets/Information_Exposure_Cheat_Sheet.html"
            ],
            'supply_chain': [
                "https://slsa.dev/",
                "https://sigstore.dev/"
            ],
            'denial_of_service': [
                "https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/"
            ]
        }
        
        refs = category_refs.get(category, [])
        references.extend(refs)
        
        return references
    
    def _generate_executive_summary(self, insights: List[ThreatInsight], file_name: str) -> ExecutiveSummary:
        """Generate high-level executive summary"""
        
        # Calculate overall risk
        critical_count = sum(1 for i in insights if i.severity == 'CRITICAL')
        high_count = sum(1 for i in insights if i.severity == 'HIGH')
        
        if critical_count > 0:
            overall_risk = 'CRITICAL'
        elif high_count > 0:
            overall_risk = 'HIGH'
        elif any(i.severity == 'MEDIUM' for i in insights):
            overall_risk = 'MEDIUM'
        else:
            overall_risk = 'LOW'
        
        # Key findings (top 5 most severe)
        sorted_insights = sorted(insights, key=lambda x: x.cvss_score, reverse=True)
        key_findings = [f"{i.severity}: {i.title}" for i in sorted_insights[:5]]
        
        # Critical assets at risk
        assets_at_risk = []
        categories = Counter(i.category for i in insights)
        if 'credential_exposure' in categories:
            assets_at_risk.append("Authentication systems and sensitive credentials")
        if 'privilege_escalation' in categories:
            assets_at_risk.append("Host system and container infrastructure")
        if 'information_disclosure' in categories:
            assets_at_risk.append("Sensitive data and intellectual property")
        if 'supply_chain' in categories:
            assets_at_risk.append("Software supply chain integrity")
        
        # Priority actions
        priority_actions = []
        if critical_count > 0:
            priority_actions.append(f"Immediately address {critical_count} critical vulnerabilities")
        if 'credential_exposure' in categories:
            priority_actions.append("Rotate all potentially exposed credentials")
        if 'privilege_escalation' in categories:
            priority_actions.append("Review and restrict container privileges")
        if 'supply_chain' in categories:
            priority_actions.append("Implement image signing and verification")
        
        # Compliance concerns
        compliance = []
        # Get CWE IDs from the original findings through the insight's ID reference
        # For now, use category-based compliance checks
        if any(i.category == 'credential_exposure' for i in insights):
            compliance.append("Credential exposure may violate PCI-DSS, SOC 2, and GDPR requirements")
        if any(i.category == 'information_disclosure' for i in insights):
            compliance.append("Missing encryption may violate data protection regulations")
        if any(i.category == 'privilege_escalation' for i in insights):
            compliance.append("Privilege escalation risks may affect compliance with security frameworks")
        
        # Estimate remediation effort
        total_issues = len(insights)
        if total_issues == 0:
            effort = "No action required"
        elif critical_count > 0:
            effort = f"High - {total_issues} issues requiring immediate attention for critical items"
        elif total_issues > 10:
            effort = f"Medium-High - {total_issues} issues to address over 2-4 weeks"
        elif total_issues > 5:
            effort = f"Medium - {total_issues} issues to address over 1-2 weeks"
        else:
            effort = f"Low - {total_issues} minor issues to address"
        
        return ExecutiveSummary(
            overall_risk_rating=overall_risk,
            key_findings=key_findings,
            critical_assets_at_risk=assets_at_risk or ["General infrastructure security"],
            recommended_priority_actions=priority_actions or ["Review all findings and implement recommended mitigations"],
            compliance_concerns=compliance or ["No specific compliance concerns identified"],
            estimated_remediation_effort=effort
        )
    
    def generate_natural_language_summary(self, insights: List[ThreatInsight]) -> str:
        """Generate a human-readable summary of all findings"""
        if not insights:
            return "No security issues were detected in the analyzed configuration."
        
        # Group by severity
        by_severity = {}
        for i in insights:
            by_severity.setdefault(i.severity, []).append(i)
        
        parts = []
        
        # Opening statement
        total = len(insights)
        critical = len(by_severity.get('CRITICAL', []))
        high = len(by_severity.get('HIGH', []))
        
        parts.append(f"Analysis identified {total} security concern{'s' if total > 1 else ''}.")
        
        if critical > 0:
            parts.append(f" CRITICAL: {critical} issue{'s' if critical > 1 else ''} requiring immediate attention.")
        if high > 0:
            parts.append(f" HIGH: {high} issue{'s' if high > 1 else ''} should be addressed soon.")
        
        # Category breakdown
        by_category = {}
        for i in insights:
            by_category.setdefault(i.category, []).append(i)
        
        parts.append(f"\n\nThe findings span {len(by_category)} categories:")
        for cat, items in sorted(by_category.items(), key=lambda x: -len(x[1])):
            parts.append(f"\n• {cat.replace('_', ' ').title()}: {len(items)} issue{'s' if len(items) > 1 else ''}")
            # Add top issue from each category
            top_issue = max(items, key=lambda x: x.cvss_score)
            parts.append(f"  - Most severe: {top_issue.title}")
        
        return ''.join(parts)
