from typing import List, Dict, Any, Tuple
from dataclasses import dataclass
from enum import Enum


class ThreatLevel(Enum):
    NONE = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass
class Fact:
    subject: str
    predicate: str
    object: Any
    confidence: float = 1.0


@dataclass
class Rule:
    name: str
    description: str
    premises: List[Tuple[str, str, Any]]
    conclusion: Tuple[str, str, Any]
    cwe_id: str
    

class LogicalReasoner:
    
    def __init__(self):
        self.facts: List[Fact] = []
        self.rules: List[Rule] = self._initialize_rules()
        self.inferred_threats: List[Dict] = []
    
    def _initialize_rules(self) -> List[Rule]:
        return [
            Rule(
                name="privileged_container_escape",
                description="Privileged containers with host network can escape to host",
                premises=[
                    ("?s", "is_privileged", True),
                    ("?s", "has_host_network", True),
                ],
                conclusion=("container_escape", "CRITICAL", 
                           "Container can escape to host system"),
                cwe_id="CWE-250"
            ),
            
            Rule(
                name="root_with_sensitive_mount",
                description="Root containers with sensitive host mounts are dangerous",
                premises=[
                    ("?s", "runs_as_root", True),
                    ("?s", "mounts_sensitive_path", True),
                ],
                conclusion=("privilege_escalation", "HIGH",
                           "Root container can access sensitive host files"),
                cwe_id="CWE-250"
            ),
            
            Rule(
                name="exposed_database_no_auth",
                description="Exposed databases without authentication are vulnerable",
                premises=[
                    ("?s", "is_database", True),
                    ("?s", "exposed_to_host", True),
                    ("?s", "has_weak_auth", True),
                ],
                conclusion=("data_breach", "CRITICAL",
                           "Database exposed without proper authentication"),
                cwe_id="CWE-306"
            ),
            
            Rule(
                name="debug_mode_exposed",
                description="Debug mode on exposed services leaks information",
                premises=[
                    ("?s", "has_debug_mode", True),
                    ("?s", "exposed_to_internet", True),
                ],
                conclusion=("information_disclosure", "HIGH",
                           "Debug mode exposes sensitive information"),
                cwe_id="CWE-489"
            ),
            
            Rule(
                name="secret_in_config",
                description="Hardcoded secrets in config files can be leaked",
                premises=[
                    ("?s", "has_hardcoded_secret", True),
                    ("?s", "in_version_control", True),
                ],
                conclusion=("credential_exposure", "CRITICAL",
                           "Hardcoded credentials may be exposed in version control"),
                cwe_id="CWE-798"
            ),
            
            Rule(
                name="no_limits_public",
                description="Services without resource limits can be exhausted",
                premises=[
                    ("?s", "has_no_resource_limits", True),
                    ("?s", "exposed_to_internet", True),
                ],
                conclusion=("denial_of_service", "MEDIUM",
                           "Service vulnerable to resource exhaustion"),
                cwe_id="CWE-770"
            ),
            
            Rule(
                name="deprecated_image_production",
                description="Deprecated images have known vulnerabilities",
                premises=[
                    ("?s", "uses_deprecated_image", True),
                    ("?s", "is_production", True),
                ],
                conclusion=("supply_chain", "HIGH",
                           "Deprecated base image with known vulnerabilities"),
                cwe_id="CWE-1104"
            ),
            
            Rule(
                name="docker_socket_web",
                description="Web services with docker socket can escape containers",
                premises=[
                    ("?s", "is_web_service", True),
                    ("?s", "mounts_docker_socket", True),
                ],
                conclusion=("container_escape", "CRITICAL",
                           "Web service can escape container via docker socket"),
                cwe_id="CWE-250"
            ),
        ]
    
    def add_fact(self, subject: str, predicate: str, obj: Any, confidence: float = 1.0):
        self.facts.append(Fact(subject, predicate, obj, confidence))
    
    def _match_pattern(self, pattern: str, value: str) -> bool:
        if pattern == "?s":
            return True
        if pattern.startswith("?"):
            return True
        return pattern == value
    
    def _check_premise(self, premise: Tuple[str, str, Any], facts: List[Fact]) -> List[Dict]:
        subject_pattern, predicate_pattern, object_pattern = premise
        matches = []
        
        for fact in facts:
            if (self._match_pattern(subject_pattern, fact.subject) and
                self._match_pattern(predicate_pattern, fact.predicate) and
                (object_pattern == "?o" or object_pattern == fact.object or 
                 (isinstance(object_pattern, bool) and fact.object == object_pattern))):
                matches.append({
                    'subject': fact.subject,
                    'predicate': fact.predicate,
                    'object': fact.object,
                    'confidence': fact.confidence
                })
        
        return matches
    
    def _apply_rule(self, rule: Rule) -> List[Dict]:
        threats = []
        
        all_bindings = []
        for premise in rule.premises:
            bindings = self._check_premise(premise, self.facts)
            if not bindings:
                return []
            all_bindings.append(bindings)
        
        threat_type, severity, description = rule.conclusion
        
        min_confidence = min(
            b['confidence'] 
            for bindings in all_bindings 
            for b in bindings
        )
        
        threats.append({
            'rule_name': rule.name,
            'rule_description': rule.description,
            'threat_type': threat_type,
            'severity': severity,
            'description': description,
            'cwe_id': rule.cwe_id,
            'confidence': min_confidence,
            'inferred': True,
            'premises_satisfied': [
                {'subject': b['subject'], 'predicate': b['predicate']}
                for bindings in all_bindings
                for b in bindings[:1]
            ]
        })
        
        return threats
    
    def infer_threats(self) -> List[Dict]:
        self.inferred_threats = []
        
        print(f"Starting logical inference with {len(self.facts)} facts and {len(self.rules)} rules")
        
        for rule in self.rules:
            threats = self._apply_rule(rule)
            self.inferred_threats.extend(threats)
            if threats:
                print(f"  Rule '{rule.name}' fired: {len(threats)} threat(s) found")
        
        print(f"Inference complete: {len(self.inferred_threats)} threats inferred")
        return self.inferred_threats
    
    def explain_threat(self, threat: Dict) -> str:
        explanation = f"""
THREAT: {threat['threat_type'].upper()}
Severity: {threat['severity']}
CWE: {threat['cwe_id']}

DESCRIPTION:
{threat['description']}

RULE APPLIED:
{threat['rule_name']}
{threat['rule_description']}

PREMISES SATISFIED:
"""
        for premise in threat.get('premises_satisfied', []):
            explanation += f"  - {premise['subject']} has property '{premise['predicate']}'\n"
        
        explanation += f"\nCONFIDENCE: {threat['confidence']*100:.1f}%"
        
        return explanation
    
    def get_rules_fired(self) -> List[str]:
        return list(set(t['rule_name'] for t in self.inferred_threats))
    
    def get_threats_by_severity(self, severity: str) -> List[Dict]:
        return [t for t in self.inferred_threats if t['severity'] == severity]
    
    def reset(self):
        self.facts = []
        self.inferred_threats = []
