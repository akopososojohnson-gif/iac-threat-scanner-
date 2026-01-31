# Algorithm 3: Risk Scoring Heuristic

## Overview

Algorithm 3 implements a CVSS-inspired risk scoring system that quantifies the severity of security findings on a standardized 0-10 scale. The heuristic formula combines vulnerability type, network exposure, and data sensitivity to produce prioritized threat rankings that enable effective remediation planning.

## Purpose and Necessity

The tool requires this algorithm because:

1. **Prioritization**: Organizations face resource constraints; risk scores enable focus on the most critical vulnerabilities first.

2. **Standardization**: The 0-10 CVSS-compatible scale provides a common language for communicating risk severity across technical and non-technical stakeholders.

3. **Contextual Assessment**: Raw vulnerability counts are insufficient; the algorithm incorporates environmental factors (exposure, data sensitivity) to assess actual risk.

4. **Calibration**: Using labeled datasets (vulnerable vs. secure), the algorithm validates that scoring parameters produce meaningful separation between high-risk and low-risk configurations.

## Algorithm Description

### Formula

```
Risk_Score = (Base_Score * Exposure_Multiplier) + Data_Sensitivity_Modifier

Where:
- Base_Score: Vulnerability type weight (5.0 - 9.0)
- Exposure_Multiplier: Network exposure factor (0.8 - 2.0)
- Data_Sensitivity_Modifier: Data classification adjustment (0.0 - 3.0)

Final score is capped at 10.0 (CVSS maximum)
```

### Base Scores by Vulnerability Category

| Category | Base Score | Rationale |
|----------|------------|-----------|
| Privilege Escalation | 9.0 | Full system compromise potential |
| Credential Exposure | 8.5 | Immediate authentication bypass |
| Information Disclosure | 7.0 | Data leakage and privacy violations |
| Supply Chain | 6.0 | Future compromise potential |
| Denial of Service | 5.0 | Availability impact only |

### Exposure Multipliers

| Exposure Level | Multiplier | Definition |
|----------------|------------|------------|
| Internet | 2.0 | Ports 80/443 bound to host (publicly accessible) |
| External | 1.5 | High ports (>1024) bound to host |
| Internal | 1.0 | Container-only ports or internal networks |
| None | 0.8 | No network exposure (batch jobs) |

### Data Sensitivity Modifiers

| Sensitivity | Modifier | Examples |
|-------------|----------|----------|
| High | 3.0 | PII, payment data, authentication services |
| Medium | 1.5 | Databases, caches, message queues |
| Low | 0.0 | Static assets, log aggregators |

### Severity Thresholds (CVSS v3.1 Compatible)

| Score Range | Severity | Action Required |
|-------------|----------|-----------------|
| 9.0 - 10.0 | CRITICAL | Immediate remediation required |
| 7.0 - 8.9 | HIGH | Remediate within 24-48 hours |
| 4.0 - 6.9 | MEDIUM | Remediate within 1-2 weeks |
| 0.0 - 3.9 | LOW | Address as resources permit |

## Calculation Example

**Scenario**: MySQL database with hardcoded root password exposed on port 3306

```
Base Score: 8.5 (Credential Exposure)
Exposure Multiplier: 2.0 (Port 3306 exposed to host)
Data Sensitivity Modifier: 3.0 (Database + password keyword)

Calculation:
Risk_Score = (8.5 * 2.0) + 3.0 = 20.0
Capped at: 10.0

Severity: CRITICAL
```

## Datasets

### Calibration Datasets

**Vulnerable Dataset (Vulhub)**
- Purpose: Validate that known vulnerable configurations score HIGH
- Target: Mean score >= 7.0
- Usage: Process findings from Algorithm 2, verify scores reflect vulnerability

**Secure Dataset (Awesome Compose)**
- Purpose: Validate that secure configurations score LOW
- Target: Mean score < 4.0
- Usage: Process findings from Algorithm 2, verify minimal false positives

**Separation Metric**
- Target difference between vulnerable and secure means: >= 3.0
- Ensures scoring effectively distinguishes risk levels

### Output Format

The algorithm produces JSON files with the following structure:

```json
{
  "metadata": {
    "filename": "docker-compose.yml",
    "source": "vulnerable",
    "generated_at": "2024-01-30T12:00:00"
  },
  "overall_risk": {
    "score": 8.5,
    "severity": "HIGH"
  },
  "findings": [
    {
      "rule_id": "RULE-008",
      "title": "Hardcoded Credential in Environment",
      "severity": "CRITICAL",
      "cvss_score": 10.0,
      "scoring_breakdown": {
        "base_score": 8.5,
        "exposure_multiplier": 2.0,
        "sensitivity_modifier": 3.0
      }
    }
  ],
  "calibration": {
    "vulnerable_dataset": {
      "mean_score": 7.8,
      "target_range": ">= 7.0",
      "calibrated": true
    },
    "secure_dataset": {
      "mean_score": 2.3,
      "target_range": "< 4.0",
      "calibrated": true
    }
  }
}
```

## Overall Risk Calculation

For configurations with multiple findings, the overall risk score uses a weighted average of the top 5 highest scores:

```python
weights = [1.0, 0.8, 0.6, 0.4, 0.2]
overall_score = weighted_average(top_5_scores, weights)
```

This approach ensures that:
- A single critical finding elevates the overall score
- Multiple low-severity findings cannot mask critical issues
- The score reflects the worst-case scenario realistically

## Academic Foundation

The scoring system is based on:

1. **CVSS v3.1**: Common Vulnerability Scoring Standard (first.org/cvss)
2. **Risk Analysis**: Multi-factor risk assessment methodology
3. **DREAD Model**: Microsoft's risk rating system (Damage, Reproducibility, Exploitability, Affected users, Discoverability)

## Usage

### Training Mode
```python
from algorithm3_risk_scorer import train_algorithm3

# Train and calibrate on all findings
results = train_algorithm3()
```

### Individual Scoring
```python
from algorithm3_risk_scorer import RiskScoringHeuristic

scorer = RiskScoringHeuristic()

# Score a single finding
scores = scorer.calculate_score(
    category="credential_exposure",
    exposure_level="internet",
    data_sensitivity="high"
)

print(f"CVSS Score: {scores['cvss_score']}")
print(f"Severity: {scorer.score_to_severity(scores['cvss_score'])}")
```

## Integration

Algorithm 3 receives input from:
- Algorithm 2 (Rule Engine): Findings with vulnerability categories

Algorithm 3 provides output to:
- Frontend UI: Risk gauge visualization, sortable threat tables
- Report Generator: Prioritized remediation lists
- CI/CD Integration: Build failure thresholds based on score

## Calibration and Validation

The algorithm includes automatic calibration validation:

1. **Vulnerable Dataset Check**: Ensures mean score >= 7.0
2. **Secure Dataset Check**: Ensures mean score < 4.0
3. **Separation Check**: Ensures difference >= 3.0

If calibration fails, the base scores and multipliers can be adjusted to achieve proper separation.

## Limitations

1. **Static Weights**: Base scores are fixed; dynamic adjustment based on threat intelligence is not implemented
2. **No Temporal Factors**: Does not consider vulnerability age or exploit availability
3. **Simplified Exposure**: Binary exposure levels may not capture complex network topologies

## Future Enhancements

1. **Machine Learning Calibration**: Learn optimal weights from labeled datasets
2. **Threat Intelligence Integration**: Adjust scores based on active exploitation
3. **Temporal Scoring**: Decay scores for old vulnerabilities with no exploits
4. **Custom Weight Profiles**: Organization-specific risk weightings
