# Algorithm 4: Pattern Matcher (Secret Detection)

## Overview

Algorithm 4 implements a defense-in-depth secret detection system that complements the rule-based analysis of Algorithm 2 with pattern matching and entropy-based filtering. The algorithm scans Infrastructure-as-Code files for hardcoded credentials, API keys, private keys, and database connection strings using regular expressions enhanced with Shannon entropy calculation to reduce false positives.

## Purpose and Necessity

The tool requires this algorithm because:

1. **Defense in Depth**: While Algorithm 2 detects credential exposure through rule-based analysis, Algorithm 4 provides additional coverage through pattern matching, ensuring comprehensive secret detection.

2. **Pattern Diversity**: Different secret types (passwords, API keys, tokens, certificates) require specialized detection patterns that complement the general rules of Algorithm 2.

3. **False Positive Reduction**: Shannon entropy calculation distinguishes between real secrets (high randomness) and placeholders (low randomness), improving detection accuracy.

4. **Explainable Detection**: Regular expressions provide deterministic, explainable detection that can be audited and validated, aligning with academic research standards.

## Algorithm Description

### Input
- Raw YAML content from IaC files
- File path for metadata tracking

### Output
- SecretFinding objects with type classification
- Line numbers for precise location
- Entropy scores for confidence assessment
- Masked values for safe display

### Detection Pipeline

#### Step 1: Pattern Matching
The algorithm applies regular expressions for five secret categories:

**Password Patterns**
- Environment variables containing "password", "passwd", "pwd"
- Database-specific passwords (mysql_password, postgres_password)
- Admin and root passwords

**API Key Patterns**
- Generic API keys (api_key, apikey)
- Cloud provider keys (AWS access keys)
- Client secrets and secret keys

**Private Key Patterns**
- PEM-encoded private keys (RSA, DSA, EC, OpenSSH)
- Certificate private keys

**Token Patterns**
- Bearer tokens
- Access tokens and JWTs
- Service-specific tokens (GitHub, GitLab, Docker)

**Connection String Patterns**
- Database URLs with embedded credentials
- MongoDB, MySQL, PostgreSQL, Redis connection strings

#### Step 2: False Positive Filtering
Before accepting a match, the algorithm checks for common false positive indicators:

- Environment variable interpolation (${VAR})
- Placeholder values (changeme, password, secret)
- Template prefixes (your_, my_)
- Development markers (TODO, FIXME)
- Mask patterns (xxx, ***)"

#### Step 3: Entropy Calculation
For remaining matches, Shannon entropy is calculated to assess randomness:

```
H(X) = -sum(p(x) * log2(p(x)))
```

Where p(x) is the probability of character x in the string.

**Entropy Thresholds**
- High confidence (> 4.5): Likely real secret
- Medium confidence (3.0 - 4.5): Probable secret
- Low confidence (< 3.0): Possible placeholder

#### Step 4: Severity Assignment
Based on secret type and confidence:

| Secret Type | High Confidence | Medium Confidence |
|-------------|-----------------|-------------------|
| Private Key | CRITICAL | HIGH |
| Password | CRITICAL | HIGH |
| API Key | HIGH | MEDIUM |
| Token | HIGH | MEDIUM |
| Connection String | CRITICAL | HIGH |

### Why Regex + Entropy vs. Machine Learning

The algorithm uses regular expressions with entropy filtering rather than machine learning for several reasons:

1. **Determinism**: Regex patterns produce consistent, reproducible results
2. **Explainability**: Matches can be directly traced to specific patterns
3. **No Training Data Required**: Patterns are hand-crafted based on known secret formats
4. **Speed**: Regex matching is computationally efficient
5. **Transparency**: Security researchers can audit and verify patterns

## Datasets

### Training and Validation

**Vulnerable Dataset (Vulhub)**
- Purpose: Validate high detection rate on known vulnerable configurations
- Expected: High number of secret findings
- Usage: Verify patterns detect secrets in realistic vulnerable scenarios

**Secure Dataset (Awesome Compose)**
- Purpose: Validate low false positive rate on secure configurations
- Expected: Minimal secret findings
- Usage: Verify patterns do not incorrectly flag legitimate configurations

**Test Cases**
- WebGoat, DVWA, Juice Shop: Labeled validation of detection accuracy

### Performance Metrics

The algorithm tracks:
- True Positives: Secrets correctly identified
- False Positives: Legitimate values incorrectly flagged
- Detection Rate: Percentage of actual secrets found
- False Positive Rate: Percentage of incorrect flags

## Output Format

The algorithm produces JSON files with the following structure:

```json
{
  "metadata": {
    "file_path": "/path/to/docker-compose.yml",
    "source": "vulnerable",
    "generated_at": "2024-01-30T12:00:00"
  },
  "secrets": [
    {
      "type": "password",
      "match": "DB_PASSWORD=se****et",
      "line_number": 15,
      "line_content": "DB_PASSWORD=secret12345",
      "confidence": "high",
      "severity": "CRITICAL",
      "entropy": 4.8
    }
  ],
  "statistics": {
    "total_secrets": 3,
    "by_type": {
      "password": 2,
      "api_key": 1
    },
    "by_severity": {
      "CRITICAL": 2,
      "HIGH": 1
    }
  }
}
```

## Pattern Library

### Password Patterns
```regex
(?i)(password|passwd|pwd)\s*[=:]\s*["\'][^"\']{4,}["\']
```
Matches password assignments with minimum length of 4 characters.

### API Key Patterns
```regex
(?i)(api[_-]?key|apikey)\s*[=:]\s*["\'][a-zA-Z0-9]{16,}["\']
```
Matches API keys with minimum length of 16 alphanumeric characters.

### Private Key Patterns
```regex
-----BEGIN (RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----
```
Matches PEM-encoded private key headers.

### Token Patterns
```regex
(?i)(bearer\s+[a-zA-Z0-9\-\._]+)
```
Matches Bearer token authentication headers.

### Connection String Patterns
```regex
(?i)(mongodb|mysql|postgres|redis)://[^:]+:[^@]+@
```
Matches database connection strings with embedded credentials.

## Entropy-Based Filtering

### Shannon Entropy

The algorithm uses Shannon entropy to measure the randomness of potential secrets:

```
H(X) = -sum(p(x) * log2(p(x)))
```

Where:
- H(X) is the entropy in bits
- p(x) is the probability of character x
- sum is over all unique characters

### Interpretation

- **High Entropy (> 4.5)**: String is highly random, likely a real secret
- **Medium Entropy (3.0 - 4.5)**: Moderate randomness, probable secret
- **Low Entropy (< 3.0)**: Low randomness, likely placeholder or pattern

### Example Entropy Values

| String | Entropy | Assessment |
|--------|---------|------------|
| "password123" | 3.2 | Low (pattern + sequential) |
| "secret" | 2.4 | Low (dictionary word) |
| "AKIAIOSFODNN7EXAMPLE" | 4.2 | Medium (AWS key format) |
| "g5T#9kL$2mP*7vQ" | 5.8 | High (random characters) |

## Usage

### Training Mode
```python
from algorithm4_pattern_matcher import train_algorithm4

# Scan all datasets and generate models
results = train_algorithm4()
```

### Individual Scan
```python
from algorithm4_pattern_matcher import PatternMatcher

matcher = PatternMatcher()

# Scan file
result = matcher.scan_file(
    file_path=Path("docker-compose.yml"),
    source="test"
)

# Access findings
for secret in result.secrets:
    print(f"{secret.severity}: {secret.secret_type} at line {secret.line_number}")
```

### Content Scanning
```python
content = """
services:
  db:
    environment:
      PASSWORD: secret123
"""

findings = matcher.scan_content(content)
for finding in findings:
    print(f"Entropy: {finding.entropy:.2f}, Confidence: {finding.confidence}")
```

## Integration

Algorithm 4 receives input from:
- Raw IaC files (YAML content)

Algorithm 4 provides output to:
- Algorithm 2 (Rule Engine): Additional credential findings
- Frontend UI: Secrets table with confidence indicators
- Report Generator: Credential exposure summary

## Comparison with Algorithm 2

| Aspect | Algorithm 2 (Rule Engine) | Algorithm 4 (Pattern Matcher) |
|--------|---------------------------|-------------------------------|
| Detection Method | Logical rules on graph | Regex patterns on content |
| Scope | Service-level attributes | Line-level text patterns |
| Context Awareness | Considers relationships | Content-only analysis |
| False Positive Handling | Rule confidence | Entropy filtering |
| Primary Use | Structural vulnerabilities | Credential detection |

## Limitations

1. **Pattern Coverage**: New secret formats require manual pattern updates
2. **Encoded Secrets**: Base64-encoded or encrypted secrets are not detected
3. **Context Blindness**: Cannot distinguish test credentials from production
4. **Entropy Thresholds**: Fixed thresholds may not suit all environments

## Future Enhancements

1. **Machine Learning Augmentation**: Train classifiers on entropy-labeled data
2. **Custom Pattern Support**: User-defined regex patterns via configuration
3. **Secret Validation**: Verify detected secrets against services
4. **Temporal Analysis**: Track secret rotation and aging

## Academic References

1. Shannon, C.E. (1948). "A Mathematical Theory of Communication"
2. GitLeaks: github.com/zricethezav/gitleaks - Secret detection patterns
3. TruffleHog: github.com/trufflesecurity/truffleHog - Entropy-based detection
