"""
Algorithm 3: Risk Scoring Heuristic
Calculates severity scores (0-10) for prioritization
"""
from typing import List, Dict, Any
from .rule_engine import RuleFinding


class RiskScorer:
    """
    Calculates CVSS-like risk scores for findings
    """
    
    # Base scores by vulnerability type
    BASE_SCORES = {
        'privilege_escalation': 9.0,
        'credential_exposure': 8.5,
        'sql_injection': 8.0,
        'information_disclosure': 7.0,
        'denial_of_service': 5.0,
        'supply_chain': 6.0,
    }
    
    # Exposure multipliers
    EXPOSURE_MULTIPLIERS = {
        'internet': 2.0,      # Port 80/443 exposed
        'external': 1.5,      # High port exposed
        'internal': 1.0,      # Internal network only
        'none': 0.8,          # No network exposure
    }
    
    # Data sensitivity modifiers
    SENSITIVITY_MODIFIERS = {
        'high': 3.0,      # PII, payment data
        'medium': 1.5,    # Databases
        'low': 0.0,       # Static assets
    }
    
    # Severity thresholds
    SEVERITY_THRESHOLDS = [
        (9.0, 'CRITICAL'),
        (7.0, 'HIGH'),
        (4.0, 'MEDIUM'),
        (0.0, 'LOW'),
    ]
    
    def score_and_enrich(self, findings: List[RuleFinding], graph, secrets: List[Dict]) -> List[Dict]:
        """
        Calculate risk scores and enrich findings with metadata
        """
        enriched = []
        
        for finding in findings:
            # Get base score
            base_score = self.BASE_SCORES.get(finding.category, 5.0)
            
            # Get exposure factor
            exposure = self._get_exposure(graph, finding.service_name)
            exposure_factor = self.EXPOSURE_MULTIPLIERS.get(exposure, 1.0)
            
            # Get sensitivity modifier
            sensitivity = self._get_sensitivity(graph, finding.service_name)
            sensitivity_mod = self.SENSITIVITY_MODIFIERS.get(sensitivity, 0.0)
            
            # Calculate final score
            raw_score = (base_score * exposure_factor) + sensitivity_mod
            
            # Cap at 10.0
            final_score = min(raw_score, 10.0)
            
            # Determine severity
            calculated_severity = self._score_to_severity(final_score)
            
            # Use the higher of rule severity or calculated severity
            severity_priority = {'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1}
            final_severity = finding.severity if severity_priority.get(finding.severity, 0) >= severity_priority.get(calculated_severity, 0) else calculated_severity
            
            enriched.append({
                'id': finding.rule_id,
                'severity': final_severity,
                'category': finding.category,
                'title': finding.title,
                'description': finding.description,
                'location': {
                    'service': finding.service_name,
                    'file': 'docker-compose.yml',
                },
                'evidence': finding.evidence,
                'remediation': finding.remediation,
                'cwe_id': finding.cwe_id,
                'cvss_score': round(final_score, 1),
            })
        
        # Add secret findings
        for secret in secrets:
            if secret.get('severity') == 'CRITICAL':
                base_score = 8.5
            else:
                base_score = 7.0
            
            enriched.append({
                'id': 'SECRET-001',
                'severity': secret.get('severity', 'HIGH'),
                'category': 'credential_exposure',
                'title': f"Hardcoded Secret Detected: {secret.get('type', 'unknown')}",
                'description': f"Potential {secret.get('type', 'secret')} found in configuration",
                'location': {
                    'line': secret.get('line_number', 0),
                    'service': 'unknown',
                },
                'evidence': {
                    'match': secret.get('match', ''),
                    'line_content': secret.get('line_content', '')
                },
                'remediation': 'Use Docker secrets or environment variables from secure vault',
                'cwe_id': 'CWE-798',
                'cvss_score': round(min(base_score * 1.5, 10.0), 1),
            })
        
        # Sort by CVSS score descending
        enriched.sort(key=lambda x: x['cvss_score'], reverse=True)
        
        return enriched
    
    def _get_exposure(self, graph, service_name: str) -> str:
        """Determine exposure level of a service"""
        if service_name == 'global':
            return 'internal'
        
        for node, attrs in graph.graph.nodes(data=True):
            if node == service_name:
                if attrs.get('exposed'):
                    ports = attrs.get('ports', [])
                    for port in ports:
                        # Check for HTTP/HTTPS
                        if ':80' in port or ':443' in port or '80:' in port or '443:' in port:
                            return 'internet'
                    return 'external'
                return 'internal'
        return 'none'
    
    def _get_sensitivity(self, graph, service_name: str) -> str:
        """Determine data sensitivity of a service"""
        if service_name == 'global':
            return 'low'
        
        for node, attrs in graph.graph.nodes(data=True):
            if node == service_name:
                return attrs.get('sensitivity', 'low')
        return 'low'
    
    def _score_to_severity(self, score: float) -> str:
        """Convert numeric score to severity label"""
        for threshold, severity in self.SEVERITY_THRESHOLDS:
            if score >= threshold:
                return severity
        return 'LOW'
