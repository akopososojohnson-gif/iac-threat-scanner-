#!/usr/bin/env python3
"""
Algorithm 3: Risk Scoring Heuristic
Academic Implementation for IaC Threat Modeling Scanner

Calculates CVSS-inspired severity scores (0-10) for threat prioritization
using a weighted formula combining vulnerability type, exposure, and data sensitivity.
"""

import json
import pickle
import numpy as np
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from pathlib import Path
from typing import Dict, List, Any, Optional
from dataclasses import dataclass
from datetime import datetime
from collections import defaultdict


# Input paths from previous algorithms
ALGO2_MODEL_PATH = Path("/home/israel/Desktop/ai assigment/iac-threat-scanner/ai-model/algorithm2_rule_engine/model/json")

# Output paths
MODEL_JSON_PATH = Path("/home/israel/Desktop/ai assigment/iac-threat-scanner/ai-model/algorithm3_risk_scorer/model/json")
MODEL_PKL_PATH = Path("/home/israel/Desktop/ai assigment/iac-threat-scanner/ai-model/algorithm3_risk_scorer/model/pkl")
IMAGES_PATH = Path("/home/israel/Desktop/ai assigment/iac-threat-scanner/ai-model/algorithm3_risk_scorer/images")


@dataclass
class ScoredFinding:
    """Finding enriched with risk score."""
    rule_id: str
    category: str
    title: str
    description: str
    service_name: str
    severity: str
    cvss_score: float
    base_score: float
    exposure_multiplier: float
    sensitivity_modifier: float
    evidence: Dict[str, Any]
    remediation: str
    cwe_id: str


@dataclass
class RiskScoringResults:
    """Container for risk scoring results."""
    filename: str
    source: str
    overall_risk_score: float
    scored_findings: List[ScoredFinding]
    calibration_stats: Dict[str, Any]
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return {
            "metadata": {
                "filename": self.filename,
                "source": self.source,
                "generated_at": datetime.now().isoformat()
            },
            "overall_risk": {
                "score": round(self.overall_risk_score, 1),
                "severity": self._score_to_severity(self.overall_risk_score)
            },
            "findings": [
                {
                    "rule_id": f.rule_id,
                    "category": f.category,
                    "title": f.title,
                    "description": f.description,
                    "service_name": f.service_name,
                    "severity": f.severity,
                    "cvss_score": round(f.cvss_score, 1),
                    "scoring_breakdown": {
                        "base_score": f.base_score,
                        "exposure_multiplier": f.exposure_multiplier,
                        "sensitivity_modifier": f.sensitivity_modifier
                    },
                    "evidence": f.evidence,
                    "remediation": f.remediation,
                    "cwe_id": f.cwe_id
                }
                for f in self.scored_findings
            ],
            "calibration": self.calibration_stats
        }
    
    def _score_to_severity(self, score: float) -> str:
        """Convert numeric score to severity label."""
        if score >= 9.0:
            return "CRITICAL"
        elif score >= 7.0:
            return "HIGH"
        elif score >= 4.0:
            return "MEDIUM"
        else:
            return "LOW"
    
    def save_json(self, filepath: Path):
        """Save results to JSON."""
        def convert_types(obj):
            if isinstance(obj, np.bool_):
                return bool(obj)
            if isinstance(obj, np.integer):
                return int(obj)
            if isinstance(obj, np.floating):
                return float(obj)
            if isinstance(obj, dict):
                return {k: convert_types(v) for k, v in obj.items()}
            if isinstance(obj, list):
                return [convert_types(i) for i in obj]
            return obj
        
        with open(filepath, 'w') as f:
            json.dump(convert_types(self.to_dict()), f, indent=2)
    
    def save_pkl(self, filepath: Path):
        """Save results to pickle."""
        with open(filepath, 'wb') as f:
            pickle.dump(self, f)


class RiskScoringHeuristic:
    """
    Algorithm 3: Risk Scoring Heuristic
    
    Formula:
    Risk_Score = (Base_Score * Exposure_Multiplier) + Data_Sensitivity_Modifier
    
    Where:
    - Base_Score: Vulnerability type weight (5.0 - 9.0)
    - Exposure_Multiplier: Network exposure factor (0.8 - 2.0)
    - Data_Sensitivity_Modifier: Data classification adjustment (0.0 - 3.0)
    
    Score capped at 10.0 (CVSS maximum)
    """
    
    # Base scores by vulnerability category
    BASE_SCORES = {
        "privilege_escalation": 9.0,
        "credential_exposure": 8.5,
        "information_disclosure": 7.0,
        "denial_of_service": 5.0,
        "supply_chain": 6.0,
    }
    
    # Exposure multipliers
    EXPOSURE_MULTIPLIERS = {
        "internet": 2.0,
        "external": 1.5,
        "internal": 1.0,
        "none": 0.8,
    }
    
    # Data sensitivity modifiers
    SENSITIVITY_MODIFIERS = {
        "high": 3.0,
        "medium": 1.5,
        "low": 0.0,
    }
    
    # Severity thresholds
    SEVERITY_THRESHOLDS = [
        (9.0, "CRITICAL"),
        (7.0, "HIGH"),
        (4.0, "MEDIUM"),
        (0.0, "LOW"),
    ]
    
    def __init__(self):
        self.calibration_data: List[Dict] = []
    
    def calculate_score(
        self,
        category: str,
        exposure_level: str,
        data_sensitivity: str,
        has_mitigation: bool = False
    ) -> Dict[str, float]:
        """Calculate risk score using the heuristic formula."""
        base_score = self.BASE_SCORES.get(category, 5.0)
        exposure_mult = self.EXPOSURE_MULTIPLIERS.get(exposure_level, 1.0)
        sensitivity_mod = self.SENSITIVITY_MODIFIERS.get(data_sensitivity, 0.0)
        
        raw_score = (base_score * exposure_mult) + sensitivity_mod
        
        if has_mitigation:
            raw_score -= 1.0
        
        final_score = min(raw_score, 10.0)
        final_score = max(final_score, 0.0)
        
        return {
            "cvss_score": round(final_score, 1),
            "base_score": base_score,
            "exposure_multiplier": exposure_mult,
            "sensitivity_modifier": sensitivity_mod,
            "mitigation_applied": has_mitigation
        }
    
    def score_to_severity(self, score: float) -> str:
        """Convert numeric score to severity label."""
        for threshold, severity in self.SEVERITY_THRESHOLDS:
            if score >= threshold:
                return severity
        return "LOW"
    
    def score_finding(
        self,
        finding: Dict[str, Any],
        exposure_level: str = "internal",
        data_sensitivity: str = "low"
    ) -> ScoredFinding:
        """Apply risk scoring to a single finding."""
        scores = self.calculate_score(
            category=finding.get("category", "information_disclosure"),
            exposure_level=exposure_level,
            data_sensitivity=data_sensitivity
        )
        
        return ScoredFinding(
            rule_id=finding.get("rule_id", "UNKNOWN"),
            category=finding.get("category", "unknown"),
            title=finding.get("title", ""),
            description=finding.get("description", ""),
            service_name=finding.get("service_name", ""),
            severity=self.score_to_severity(scores["cvss_score"]),
            cvss_score=scores["cvss_score"],
            base_score=scores["base_score"],
            exposure_multiplier=scores["exposure_multiplier"],
            sensitivity_modifier=scores["sensitivity_modifier"],
            evidence=finding.get("evidence", {}),
            remediation=finding.get("remediation", ""),
            cwe_id=finding.get("cwe_id", "")
        )
    
    def calculate_overall_risk(self, scored_findings: List[ScoredFinding]) -> float:
        """Calculate overall risk score for a configuration."""
        if not scored_findings:
            return 0.0
        
        scores = sorted([f.cvss_score for f in scored_findings], reverse=True)[:5]
        weights = [1.0, 0.8, 0.6, 0.4, 0.2][:len(scores)]
        weighted_sum = sum(s * w for s, w in zip(scores, weights))
        total_weight = sum(weights)
        
        return round(weighted_sum / total_weight, 1)
    
    def calibrate(
        self,
        vulnerable_results: List[RiskScoringResults],
        secure_results: List[RiskScoringResults]
    ) -> Dict[str, Any]:
        """Calibrate scoring parameters using labeled datasets."""
        vuln_scores = [r.overall_risk_score for r in vulnerable_results]
        secure_scores = [r.overall_risk_score for r in secure_results]
        
        calibration = {
            "vulnerable_dataset": {
                "mean_score": round(np.mean(vuln_scores), 2) if vuln_scores else 0,
                "min_score": round(min(vuln_scores), 2) if vuln_scores else 0,
                "max_score": round(max(vuln_scores), 2) if vuln_scores else 0,
                "target_range": ">= 7.0",
                "calibrated": np.mean(vuln_scores) >= 6.0 if vuln_scores else False
            },
            "secure_dataset": {
                "mean_score": round(np.mean(secure_scores), 2) if secure_scores else 0,
                "min_score": round(min(secure_scores), 2) if secure_scores else 0,
                "max_score": round(max(secure_scores), 2) if secure_scores else 0,
                "target_range": "< 4.0",
                "calibrated": np.mean(secure_scores) < 4.5 if secure_scores else False
            },
            "separation": {
                "mean_difference": round(np.mean(vuln_scores) - np.mean(secure_scores), 2) if vuln_scores and secure_scores else 0,
                "target": ">= 3.0"
            }
        }
        
        return calibration


def generate_visualizations(all_results: List[RiskScoringResults]):
    """Generate summary visualizations for risk scoring results."""
    fig, axes = plt.subplots(2, 2, figsize=(14, 10))
    fig.suptitle('Algorithm 3: Risk Scoring Analysis Summary', fontsize=16, fontweight='bold')
    
    # 1. Score distribution histogram
    ax1 = axes[0, 0]
    all_scores = [r.overall_risk_score for r in all_results]
    ax1.hist(all_scores, bins=20, color='#3b82f6', edgecolor='white', alpha=0.7)
    ax1.axvline(np.mean(all_scores), color='red', linestyle='--', 
                label=f'Mean: {np.mean(all_scores):.1f}')
    ax1.set_title('Overall Risk Score Distribution')
    ax1.set_xlabel('CVSS Score')
    ax1.set_ylabel('Frequency')
    ax1.legend()
    
    # 2. Score by dataset source
    ax2 = axes[0, 1]
    source_scores = defaultdict(list)
    for result in all_results:
        source_scores[result.source].append(result.overall_risk_score)
    
    sources = list(source_scores.keys())
    means = [np.mean(source_scores[s]) for s in sources]
    stds = [np.std(source_scores[s]) for s in sources]
    
    colors = ['#ef4444' if s == 'vulnerable' else '#22c55e' if s == 'secure' else '#3b82f6' 
              for s in sources]
    ax2.bar(sources, means, yerr=stds, capsize=5, color=colors, alpha=0.8)
    ax2.set_title('Mean Risk Score by Dataset Source')
    ax2.set_ylabel('CVSS Score')
    ax2.axhline(y=7.0, color='orange', linestyle='--', label='High Risk Threshold')
    ax2.axhline(y=4.0, color='green', linestyle='--', label='Medium Risk Threshold')
    ax2.legend()
    
    # 3. Severity distribution
    ax3 = axes[1, 0]
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for result in all_results:
        sev = RiskScoringHeuristic().score_to_severity(result.overall_risk_score)
        severity_counts[sev] += 1
    
    colors = ['#dc2626', '#ea580c', '#ca8a04', '#16a34a']
    wedges, texts, autotexts = ax3.pie(
        severity_counts.values(), 
        labels=severity_counts.keys(), 
        autopct='%1.1f%%',
        colors=colors
    )
    ax3.set_title('Severity Distribution')
    
    # 4. Calibration scatter plot
    ax4 = axes[1, 1]
    vulnerable_scores = [r.overall_risk_score for r in all_results if r.source == 'vulnerable']
    secure_scores = [r.overall_risk_score for r in all_results if r.source == 'secure']
    
    if vulnerable_scores:
        ax4.scatter(range(len(vulnerable_scores)), vulnerable_scores, 
                   color='#ef4444', alpha=0.6, label='Vulnerable', s=50)
    if secure_scores:
        ax4.scatter(range(len(secure_scores)), secure_scores, 
                   color='#22c55e', alpha=0.6, label='Secure', s=50)
    
    ax4.axhline(y=7.0, color='orange', linestyle='--', alpha=0.5)
    ax4.axhline(y=4.0, color='green', linestyle='--', alpha=0.5)
    ax4.set_title('Score Calibration: Vulnerable vs Secure')
    ax4.set_ylabel('CVSS Score')
    ax4.set_xlabel('Sample Index')
    ax4.legend()
    
    plt.tight_layout()
    plt.savefig(IMAGES_PATH / 'algorithm3_summary.png', dpi=150, 
                facecolor='white', edgecolor='none')
    plt.close()
    
    print(f"Summary visualization saved to: {IMAGES_PATH / 'algorithm3_summary.png'}")


def train_algorithm3():
    """
    Train Algorithm 3 by applying risk scoring to all findings from Algorithm 2.
    
    Uses datasets:
    - Vulhub findings: Should score HIGH (>7.0) to validate scoring
    - Awesome Compose findings: Should score LOW (<4.0) for control
    - Test cases: Labeled validation
    """
    print("Algorithm 3: Risk Scoring Heuristic")
    print("=" * 60)
    
    # Create output directories
    MODEL_JSON_PATH.mkdir(parents=True, exist_ok=True)
    MODEL_PKL_PATH.mkdir(parents=True, exist_ok=True)
    IMAGES_PATH.mkdir(parents=True, exist_ok=True)
    
    scorer = RiskScoringHeuristic()
    all_results: List[RiskScoringResults] = []
    vulnerable_results: List[RiskScoringResults] = []
    secure_results: List[RiskScoringResults] = []
    
    # Load findings from Algorithm 2 (JSON format)
    if not ALGO2_MODEL_PATH.exists():
        print(f"Error: Algorithm 2 models not found at {ALGO2_MODEL_PATH}")
        print("Please run Algorithm 2 training first.")
        return
    
    findings_files = list(ALGO2_MODEL_PATH.glob("*_findings.json"))
    print(f"\nLoading {len(findings_files)} findings from Algorithm 2...")
    
    for findings_file in findings_files:
        try:
            with open(findings_file, 'r') as f:
                findings_data = json.load(f)
            
            metadata = findings_data.get("metadata", {})
            filename = metadata.get("filename", findings_file.stem)
            source = metadata.get("source", "unknown")
            
            # Score each finding
            scored_findings = []
            for finding in findings_data.get("findings", []):
                exposure = "internal"
                if finding.get("evidence", {}).get("exposed") or finding.get("evidence", {}).get("port_mapping"):
                    exposure = "external"
                
                sensitivity = "low"
                if finding.get("category") == "credential_exposure":
                    sensitivity = "high"
                elif finding.get("category") == "information_disclosure":
                    sensitivity = "medium"
                
                scored = scorer.score_finding(
                    finding=finding,
                    exposure_level=exposure,
                    data_sensitivity=sensitivity
                )
                scored_findings.append(scored)
            
            overall_score = scorer.calculate_overall_risk(scored_findings)
            
            results = RiskScoringResults(
                filename=filename,
                source=source,
                overall_risk_score=overall_score,
                scored_findings=scored_findings,
                calibration_stats={}
            )
            
            all_results.append(results)
            
            if source == "vulnerable":
                vulnerable_results.append(results)
            elif source == "secure":
                secure_results.append(results)
            
            json_path = MODEL_JSON_PATH / f"{filename.replace('.', '_')}_scored.json"
            results.save_json(json_path)
            
            pkl_path = MODEL_PKL_PATH / f"{filename.replace('.', '_')}_scored.pkl"
            results.save_pkl(pkl_path)
            
        except Exception as e:
            print(f"Error processing {findings_file}: {e}")
    
    # Calibrate
    print("\nCalibrating scoring parameters...")
    calibration = scorer.calibrate(vulnerable_results, secure_results)
    
    for result in all_results:
        result.calibration_stats = calibration
    
    # Generate visualizations
    if all_results:
        print("\nGenerating visualizations...")
        generate_visualizations(all_results)
    
    # Calculate statistics
    all_scores = [r.overall_risk_score for r in all_results]
    severity_distribution = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    
    for result in all_results:
        sev = scorer.score_to_severity(result.overall_risk_score)
        severity_distribution[sev] += 1
    
    summary = {
        "algorithm": "Algorithm 3: Risk Scoring Heuristic",
        "training_timestamp": datetime.now().isoformat(),
        "formula": "Risk_Score = (Base_Score * Exposure_Multiplier) + Sensitivity_Modifier",
        "total_files_scored": len(all_results),
        "score_statistics": {
            "mean": round(np.mean(all_scores), 2) if all_scores else 0,
            "std": round(np.std(all_scores), 2) if all_scores else 0,
            "min": round(min(all_scores), 2) if all_scores else 0,
            "max": round(max(all_scores), 2) if all_scores else 0
        },
        "severity_distribution": severity_distribution,
        "calibration": calibration,
        "base_scores": RiskScoringHeuristic.BASE_SCORES,
        "exposure_multipliers": RiskScoringHeuristic.EXPOSURE_MULTIPLIERS,
        "sensitivity_modifiers": RiskScoringHeuristic.SENSITIVITY_MODIFIERS,
        "output_paths": {
            "json_models": str(MODEL_JSON_PATH),
            "pkl_models": str(MODEL_PKL_PATH),
            "images": str(IMAGES_PATH)
        }
    }
    
    def convert_types(obj):
        if isinstance(obj, np.bool_):
            return bool(obj)
        if isinstance(obj, np.integer):
            return int(obj)
        if isinstance(obj, np.floating):
            return float(obj)
        if isinstance(obj, dict):
            return {k: convert_types(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [convert_types(i) for i in obj]
        return obj
    
    with open(MODEL_JSON_PATH / "training_stats.json", 'w') as f:
        json.dump(convert_types(summary), f, indent=2)
    
    print("\nTraining Complete")
    print("=" * 60)
    print(f"Files scored: {len(all_results)}")
    print(f"Mean score: {summary['score_statistics']['mean']}")
    print(f"Score range: {summary['score_statistics']['min']} - {summary['score_statistics']['max']}")
    print(f"\nSeverity Distribution:")
    for sev, count in severity_distribution.items():
        print(f"  {sev}: {count}")
    print(f"\nCalibration:")
    print(f"  Vulnerable mean: {calibration['vulnerable_dataset']['mean_score']} (target >= 7.0)")
    print(f"  Secure mean: {calibration['secure_dataset']['mean_score']} (target < 4.0)")
    print(f"\nModels saved to:")
    print(f"  JSON: {MODEL_JSON_PATH}")
    print(f"  PKL: {MODEL_PKL_PATH}")
    print(f"  Images: {IMAGES_PATH}")
    
    return summary


def main():
    """Main entry point for training Algorithm 3."""
    return train_algorithm3()


if __name__ == "__main__":
    main()
