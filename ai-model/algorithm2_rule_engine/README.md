# Algorithm 2: Rule Engine

## Overview

Algorithm 2 implements a deterministic rule-based security analysis engine that applies logical inference to graph structures produced by Algorithm 1. The engine evaluates Infrastructure-as-Code configurations against 15 security rules across five vulnerability categories, producing explainable findings with remediation guidance.

## Purpose and Necessity

The tool requires this algorithm because:

1. **Explainable Analysis**: Unlike machine learning approaches that operate as black boxes, rule-based systems provide transparent reasoning for each finding, essential for academic research and security audits.

2. **Deterministic Results**: Given the same input, the rule engine always produces identical findings, enabling reproducible research and consistent security assessments.

3. **Logical Inference**: The algorithm performs graph traversal to identify multi-hop vulnerability chains, such as exposed services connecting to sensitive databases across trust boundaries.

4. **Academic Foundation**: Rule-based systems align with established research in expert systems and logical programming, providing theoretical rigor for the threat modeling approach.

## Algorithm Description

### Input
- NetworkX directed graphs from Algorithm 1
- Node attributes including service configurations
- Edge attributes including relationship types

### Output
- RuleFinding objects with vulnerability details
- CWE mappings for academic classification
- Remediation recommendations
- Statistical summaries by severity and category

### Rule Categories

#### Category 1: Privilege Escalation (3 rules)

**RULE-001: Privileged Mode**
- Detection: Container configured with `privileged: true`
- Severity: CRITICAL
- CWE-250: Execution with Unnecessary Privileges
- Rationale: Privileged containers have full access to host resources, enabling container escape attacks.

**RULE-002: Root User Execution**
- Detection: Service running as root user (UID 0)
- Severity: HIGH
- CWE-250: Execution with Unnecessary Privileges
- Rationale: Root execution increases attack surface and enables privilege escalation within containers.

**RULE-003: Dangerous Capabilities**
- Detection: Addition of dangerous Linux capabilities (ALL, SYS_ADMIN, NET_ADMIN)
- Severity: HIGH
- CWE-250: Execution with Unnecessary Privileges
- Rationale: Specific capabilities can be combined to achieve container escape.

#### Category 2: Information Disclosure (4 rules)

**RULE-004: Exposed Database Ports**
- Detection: Database services (MySQL, PostgreSQL, MongoDB, Redis) with ports bound to host
- Severity: CRITICAL
- CWE-319: Cleartext Transmission of Sensitive Information
- Rationale: Exposed databases without authentication allow direct data access.

**RULE-005: Sensitive File Mounts**
- Detection: Mounting of /etc/shadow, /etc/passwd, docker.sock, .env files
- Severity: HIGH
- CWE-311: Missing Encryption of Sensitive Data
- Rationale: Sensitive host files expose credentials and system information.

**RULE-006: Debug Mode Enabled**
- Detection: DEBUG=1, NODE_ENV=development, or similar debug configurations
- Severity: MEDIUM
- CWE-489: Active Debug Code
- Rationale: Debug modes often expose stack traces, configuration details, and internal paths.

**RULE-007: Source Code Mounts**
- Detection: Current directory (.) mounted into container
- Severity: LOW
- CWE-538: Insertion of Sensitive Information into Externally-Accessible File or Directory
- Rationale: Source code exposure may reveal implementation details and vulnerabilities.

#### Category 3: Credential Exposure (3 rules)

**RULE-008: Hardcoded Passwords**
- Detection: Environment variables containing PASSWORD, SECRET, KEY with literal values
- Severity: CRITICAL
- CWE-798: Use of Hard-coded Credentials
- Rationale: Hardcoded credentials are visible in configuration files and container images.

**RULE-009: API Keys in Configuration**
- Detection: Environment variables named API_KEY, ACCESS_KEY, SECRET_KEY
- Severity: HIGH
- CWE-798: Use of Hard-coded Credentials
- Rationale: API keys in configuration enable unauthorized service access.

**RULE-010: Connection Strings with Credentials**
- Detection: Database connection strings containing embedded passwords
- Severity: CRITICAL
- CWE-798: Use of Hard-coded Credentials
- Rationale: Connection strings expose credentials in plaintext.

#### Category 4: Denial of Service (2 rules)

**RULE-011: Missing Resource Limits**
- Detection: Services without CPU or memory limits defined
- Severity: MEDIUM
- CWE-770: Allocation of Resources Without Limits or Throttling
- Rationale: Unlimited resource consumption enables DoS attacks.

**RULE-012: Exposed Management Interfaces**
- Detection: Ports 22 (SSH), 8080, 9000, 9090 exposed to host
- Severity: MEDIUM
- CWE-419: Unprotected Primary Channel
- Rationale: Management interfaces provide administrative access.

#### Category 5: Supply Chain (3 rules)

**RULE-013: Non-deterministic Image Tags**
- Detection: Use of :latest tag or missing version tags
- Severity: MEDIUM
- CWE-1104: Use of Unmaintained Third Party Components
- Rationale: Latest tags produce non-reproducible builds with potential vulnerabilities.

**RULE-014: Deprecated Base Images**
- Detection: End-of-life images (Node.js 12/14, Python 2.7, etc.)
- Severity: MEDIUM
- CWE-1104: Use of Unmaintained Third Party Components
- Rationale: EOL images no longer receive security updates.

**RULE-015: Untrusted Registries**
- Detection: Images from non-standard registries
- Severity: LOW
- CWE-829: Inclusion of Functionality from Untrusted Control Sphere
- Rationale: Unknown registries may distribute malicious images.

## Datasets

### Training Data

**Vulhub Dataset (Primary)**
- Source: github.com/vulhub/vulhub
- Purpose: Validate rules detect known vulnerabilities
- Content: 100+ intentionally vulnerable Docker configurations
- Usage: Process graphs from Algorithm 1 to verify rule effectiveness

**Test Cases (Validation)**
- WebGoat: Educational vulnerable web application
- DVWA: Damn Vulnerable Web Application
- Juice Shop: Modern vulnerable web application
- Purpose: Labeled validation of rule accuracy

### Output Format

The algorithm produces JSON files with the following structure:

```json
{
  "metadata": {
    "filename": "docker-compose.yml",
    "source": "vulnerable",
    "generated_at": "2024-01-30T12:00:00"
  },
  "findings": [
    {
      "rule_id": "RULE-001",
      "category": "privilege_escalation",
      "title": "Container Running in Privileged Mode",
      "description": "Service 'web' runs with privileged: true",
      "service_name": "web",
      "severity": "CRITICAL",
      "evidence": {"privileged": true},
      "remediation": "Remove 'privileged: true'",
      "cwe_id": "CWE-250",
      "confidence": 1.0
    }
  ],
  "statistics": {
    "total_findings": 5,
    "by_severity": {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 1, "LOW": 1},
    "by_category": {"privilege_escalation": 1, "credential_exposure": 2}
  }
}
```

## Implementation Notes

### Pure Python Approach

The original specification suggested PyDatalog for logical inference. However, PyDatalog is incompatible with Python 3.12 due to deprecated collections.MutableSequence. This implementation uses pure Python with:

- Direct graph traversal using NetworkX
- Explicit rule methods for each security check
- Maintainable, readable code structure
- Equivalent logical expressiveness

### Explainability

Each finding includes:
- Rule identifier for traceability
- Human-readable description
- Evidence from the configuration
- Specific remediation guidance
- CWE classification for academic mapping

## Usage

### Training Mode
```python
from algorithm2_rule_engine import train_algorithm2

# Train on all graphs from Algorithm 1
results = train_algorithm2()
```

### Individual Analysis
```python
from algorithm2_rule_engine import SecurityRuleEngine
import pickle

# Load graph from Algorithm 1
with open('graph.pkl', 'rb') as f:
    graph_data = pickle.load(f)

# Apply rules
engine = SecurityRuleEngine()
results = engine.analyze(graph_data.graph, "docker-compose.yml", "vulnerable")

# Access findings
for finding in results.findings:
    print(f"{finding.severity}: {finding.title}")
```

## Integration

Algorithm 2 receives input from:
- Algorithm 1 (YAML Parser and Graph Constructor): Graph structures with node attributes

Algorithm 2 provides output to:
- Algorithm 3 (Risk Scorer): Findings for risk score calculation
- Frontend UI: Threat table display with severity indicators

## Academic References

1. MITRE CWE: cwe.mitre.org - Vulnerability classification
2. CIS Docker Benchmark: Security configuration standards
3. STRIDE Threat Model: Microsoft threat categorization framework

## Limitations

1. **Static Analysis**: Rules evaluate configuration files without runtime context
2. **Pattern Matching**: Regular expression-based detection may produce false positives
3. **No Context Awareness**: Rules do not account for compensating controls (WAF, network policies)

## Future Enhancements

1. **Custom Rules**: User-defined rule definitions via configuration
2. **Rule Prioritization**: Machine learning-based rule ordering by effectiveness
3. **False Positive Learning**: Feedback mechanism to reduce false positives
