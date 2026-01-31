#!/usr/bin/env python3
"""
Algorithm 4: Pattern Matcher (Secret Detection)
Academic Implementation for IaC Threat Modeling Scanner

Detects hardcoded credentials using regular expression patterns
with entropy calculation for false positive reduction.
"""

import json
import pickle
import re
import math
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass
from datetime import datetime
from collections import defaultdict


# Dataset paths
DATASET_VULNERABLE = Path("/home/israel/Desktop/ai assigment/iac-threat-scanner/datasets/vulnerable")
DATASET_SECURE = Path("/home/israel/Desktop/ai assigment/iac-threat-scanner/datasets/secure")
DATASET_TESTCASES = Path("/home/israel/Desktop/ai assigment/iac-threat-scanner/datasets/testcases")

# Output paths
MODEL_JSON_PATH = Path("/home/israel/Desktop/ai assigment/iac-threat-scanner/ai-model/algorithm4_pattern_matcher/model/json")
MODEL_PKL_PATH = Path("/home/israel/Desktop/ai assigment/iac-threat-scanner/ai-model/algorithm4_pattern_matcher/model/pkl")
IMAGES_PATH = Path("/home/israel/Desktop/ai assigment/iac-threat-scanner/ai-model/algorithm4_pattern_matcher/images")


@dataclass
class SecretFinding:
    """Represents a detected secret."""
    secret_type: str
    match: str
    masked_match: str
    line_number: int
    line_content: str
    confidence: str
    severity: str
    entropy: float
    file_path: str


@dataclass
class PatternMatchResults:
    """Container for pattern matching results."""
    file_path: str
    source: str
    secrets: List[SecretFinding]
    pattern_stats: Dict[str, int]
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return {
            "metadata": {
                "file_path": self.file_path,
                "source": self.source,
                "generated_at": datetime.now().isoformat()
            },
            "secrets": [
                {
                    "type": s.secret_type,
                    "match": s.masked_match,
                    "line_number": s.line_number,
                    "line_content": s.line_content[:100],
                    "confidence": s.confidence,
                    "severity": s.severity,
                    "entropy": round(s.entropy, 2)
                }
                for s in self.secrets
            ],
            "statistics": {
                "total_secrets": len(self.secrets),
                "by_type": self._count_by_type(),
                "by_severity": self._count_by_severity(),
                "by_confidence": self._count_by_confidence()
            },
            "pattern_stats": self.pattern_stats
        }
    
    def _count_by_type(self) -> Dict[str, int]:
        """Count secrets by type."""
        counts = defaultdict(int)
        for s in self.secrets:
            counts[s.secret_type] += 1
        return dict(counts)
    
    def _count_by_severity(self) -> Dict[str, int]:
        """Count secrets by severity."""
        counts = defaultdict(int)
        for s in self.secrets:
            counts[s.severity] += 1
        return dict(counts)
    
    def _count_by_confidence(self) -> Dict[str, int]:
        """Count secrets by confidence."""
        counts = defaultdict(int)
        for s in self.secrets:
            counts[s.confidence] += 1
        return dict(counts)
    
    def save_json(self, filepath: Path):
        """Save results to JSON."""
        with open(filepath, 'w') as f:
            json.dump(self.to_dict(), f, indent=2)
    
    def save_pkl(self, filepath: Path):
        """Save results to pickle."""
        with open(filepath, 'wb') as f:
            pickle.dump(self, f)


class PatternMatcher:
    """
    Algorithm 4: Pattern Matcher for Secret Detection
    
    Uses regular expressions with entropy-based filtering to detect:
    - Passwords and passphrases
    - API keys and access tokens
    - Private keys and certificates
    - Database connection strings
    """
    
    # Regex patterns by secret type
    PATTERNS = {
        "password": [
            r'(?i)(password|passwd|pwd)\s*[=:]\s*["\'][^"\']{4,}["\']',
            r'(?i)(db_pass|database_password|admin_pass|root_password)\s*[=:]\s*\S+',
            r'(?i)(mysql_password|postgres_password|redis_password)\s*[=:]\s*["\'][^"\']+["\']',
        ],
        "api_key": [
            r'(?i)(api[_-]?key|apikey)\s*[=:]\s*["\'][a-zA-Z0-9]{16,}["\']',
            r'(?i)(aws_access_key_id|aws_secret_access_key)\s*[=:]\s*["\']?[A-Z0-9]{20}["\']?',
            r'(?i)(secret[_-]?key|client[_-]?secret)\s*[=:]\s*["\'][a-zA-Z0-9]{20,}["\']',
        ],
        "private_key": [
            r'-----BEGIN (RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----',
            r'-----BEGIN PRIVATE KEY-----',
        ],
        "token": [
            r'(?i)(bearer\s+[a-zA-Z0-9\-\._]+)',
            r'(?i)(token|access_token|auth_token|jwt)\s*[=:]\s*["\'][^"\']{8,}["\']',
            r'(?i)(github_token|gitlab_token|docker_token)\s*[=:]\s*["\'][^"\']+["\']',
        ],
        "connection_string": [
            r'(?i)(mongodb|mysql|postgres|redis|amqp)://[^:]+:[^@]+@',
            r'(?i)(database_url|connection_string|db_url)\s*[=:]\s*["\'][^"\']+["\']',
        ]
    }
    
    # Placeholders that indicate false positives
    FALSE_POSITIVES = [
        '${',
        '$',
        '<',
        'changeme',
        'password',
        'secret',
        'example',
        'placeholder',
        'your_',
        'my_',
        'xxx',
        '***',
        'TODO',
        'FIXME',
        'test',
        'demo',
    ]
    
    def __init__(self):
        self.compiled_patterns = {}
        self._compile_patterns()
        self.pattern_stats = defaultdict(int)
    
    def _compile_patterns(self):
        """Compile regex patterns for performance."""
        for secret_type, patterns in self.PATTERNS.items():
            self.compiled_patterns[secret_type] = [
                re.compile(p) for p in patterns
            ]
    
    def calculate_entropy(self, text: str) -> float:
        """Calculate Shannon entropy to detect random strings."""
        if not text:
            return 0.0
        
        text = text.strip('"\' ')
        
        if len(text) < 8:
            return 0.0
        
        freq = defaultdict(int)
        for char in text:
            freq[char] += 1
        
        entropy = 0.0
        length = len(text)
        for count in freq.values():
            p = count / length
            if p > 0:
                entropy -= p * math.log2(p)
        
        return entropy
    
    def is_false_positive(self, match: str) -> bool:
        """Check if a match is likely a false positive."""
        match_lower = match.lower()
        
        if '${' in match or (match.startswith('$') and not match.startswith('$2')):
            return True
        
        for fp in self.FALSE_POSITIVES:
            if fp.lower() in match_lower:
                return True
        
        if '=' not in match and ':' not in match:
            return True
        
        return False
    
    def mask_secret(self, text: str) -> str:
        """Mask secret value for safe display."""
        value = text
        if '=' in text:
            parts = text.split('=', 1)
            key = parts[0]
            value = parts[1].strip('"\' ')
            if len(value) > 4:
                masked = value[:2] + '*' * (len(value) - 4) + value[-2:]
            else:
                masked = '****'
            return f"{key}={masked}"
        
        if ':' in text and '://' not in text:
            parts = text.split(':', 1)
            key = parts[0]
            value = parts[1].strip('"\' ')
            if len(value) > 4:
                masked = value[:2] + '*' * (len(value) - 4) + value[-2:]
            else:
                masked = '****'
            return f"{key}: {masked}"
        
        if len(text) > 15:
            return text[:10] + '****' + text[-5:]
        return '****'
    
    def scan_content(self, content: str, file_path: str = "") -> List[SecretFinding]:
        """Scan content for secrets."""
        findings = []
        lines = content.split('\n')
        
        for line_num, line in enumerate(lines, 1):
            for secret_type, patterns in self.compiled_patterns.items():
                for pattern in patterns:
                    for match in pattern.finditer(line):
                        matched_text = match.group(0)
                        
                        if self.is_false_positive(matched_text):
                            continue
                        
                        entropy = self.calculate_entropy(matched_text)
                        
                        if entropy > 4.5:
                            confidence = "high"
                            severity = "CRITICAL" if secret_type == "private_key" else "HIGH"
                        elif entropy > 3.0:
                            confidence = "medium"
                            severity = "HIGH" if secret_type == "private_key" else "MEDIUM"
                        else:
                            confidence = "low"
                            severity = "MEDIUM"
                        
                        findings.append(SecretFinding(
                            secret_type=secret_type,
                            match=matched_text,
                            masked_match=self.mask_secret(matched_text),
                            line_number=line_num,
                            line_content=line.strip(),
                            confidence=confidence,
                            severity=severity,
                            entropy=entropy,
                            file_path=file_path
                        ))
                        
                        self.pattern_stats[secret_type] += 1
        
        return findings
    
    def scan_file(self, file_path: Path, source: str) -> PatternMatchResults:
        """Scan a single file for secrets."""
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                content = f.read()
            
            secrets = self.scan_content(content, str(file_path))
            
            return PatternMatchResults(
                file_path=str(file_path),
                source=source,
                secrets=secrets,
                pattern_stats=dict(self.pattern_stats)
            )
        except Exception as e:
            print(f"Error scanning {file_path}: {e}")
            return PatternMatchResults(
                file_path=str(file_path),
                source=source,
                secrets=[],
                pattern_stats={}
            )


def generate_visualizations(all_results: List[PatternMatchResults]):
    """Generate summary visualizations for pattern matching results."""
    fig, axes = plt.subplots(2, 2, figsize=(14, 10))
    fig.suptitle('Algorithm 4: Secret Detection Analysis Summary', fontsize=16, fontweight='bold')
    
    # 1. Secrets by type
    ax1 = axes[0, 0]
    type_counts = defaultdict(int)
    for result in all_results:
        for secret in result.secrets:
            type_counts[secret.secret_type] += 1
    
    if type_counts:
        ax1.barh(list(type_counts.keys()), list(type_counts.values()), color='#8b5cf6')
        ax1.set_title('Secrets Detected by Type')
        ax1.set_xlabel('Count')
    
    # 2. Entropy distribution
    ax2 = axes[0, 1]
    all_entropies = [s.entropy for r in all_results for s in r.secrets]
    if all_entropies:
        ax2.hist(all_entropies, bins=20, color='#3b82f6', edgecolor='white', alpha=0.7)
        ax2.axvline(4.5, color='red', linestyle='--', label='High Confidence Threshold')
        ax2.axvline(3.0, color='orange', linestyle='--', label='Medium Confidence Threshold')
        ax2.set_title('Entropy Distribution of Detected Secrets')
        ax2.set_xlabel('Shannon Entropy')
        ax2.set_ylabel('Frequency')
        ax2.legend()
    
    # 3. Secrets by dataset source
    ax3 = axes[1, 0]
    source_counts = defaultdict(int)
    for result in all_results:
        source_counts[result.source] += len(result.secrets)
    
    colors = ['#ef4444' if s == 'vulnerable' else '#22c55e' if s == 'secure' else '#3b82f6' 
              for s in source_counts.keys()]
    ax3.bar(source_counts.keys(), source_counts.values(), color=colors)
    ax3.set_title('Secrets Found by Dataset Source')
    ax3.set_ylabel('Count')
    
    # 4. Confidence vs Severity scatter
    ax4 = axes[1, 1]
    confidence_map = {'low': 1, 'medium': 2, 'high': 3}
    severity_map = {'LOW': 1, 'MEDIUM': 2, 'HIGH': 3, 'CRITICAL': 4}
    
    x_vals = []
    y_vals = []
    colors = []
    
    for result in all_results:
        for secret in result.secrets:
            x_vals.append(confidence_map.get(secret.confidence, 0))
            y_vals.append(severity_map.get(secret.severity, 0))
            if secret.severity == 'CRITICAL':
                colors.append('#dc2626')
            elif secret.severity == 'HIGH':
                colors.append('#ea580c')
            elif secret.severity == 'MEDIUM':
                colors.append('#ca8a04')
            else:
                colors.append('#16a34a')
    
    if x_vals:
        ax4.scatter(x_vals, y_vals, c=colors, alpha=0.6, s=50)
        ax4.set_xticks([1, 2, 3])
        ax4.set_xticklabels(['Low', 'Medium', 'High'])
        ax4.set_yticks([1, 2, 3, 4])
        ax4.set_yticklabels(['Low', 'Medium', 'High', 'Critical'])
        ax4.set_xlabel('Confidence')
        ax4.set_ylabel('Severity')
        ax4.set_title('Confidence vs Severity Distribution')
    
    plt.tight_layout()
    plt.savefig(IMAGES_PATH / 'algorithm4_summary.png', dpi=150, 
                facecolor='white', edgecolor='none')
    plt.close()
    
    print(f"Summary visualization saved to: {IMAGES_PATH / 'algorithm4_summary.png'}")


def train_algorithm4():
    """
    Train Algorithm 4 by scanning all datasets for secrets.
    
    Datasets:
    - Vulhub: Should contain many secrets (intentionally vulnerable)
    - Awesome Compose: Should contain few/no secrets (secure examples)
    - Test cases: Labeled validation
    """
    print("Algorithm 4: Pattern Matcher (Secret Detection)")
    print("=" * 60)
    
    # Create output directories
    MODEL_JSON_PATH.mkdir(parents=True, exist_ok=True)
    MODEL_PKL_PATH.mkdir(parents=True, exist_ok=True)
    IMAGES_PATH.mkdir(parents=True, exist_ok=True)
    
    matcher = PatternMatcher()
    all_results: List[PatternMatchResults] = []
    vulnerable_results: List[PatternMatchResults] = []
    secure_results: List[PatternMatchResults] = []
    
    # Scan vulnerable dataset
    print("\nScanning vulnerable dataset (Vulhub)...")
    if DATASET_VULNERABLE.exists():
        for yaml_file in DATASET_VULNERABLE.rglob("*.yml"):
            result = matcher.scan_file(yaml_file, "vulnerable")
            all_results.append(result)
            vulnerable_results.append(result)
            
            json_path = MODEL_JSON_PATH / f"{yaml_file.stem}_secrets.json"
            result.save_json(json_path)
            
            pkl_path = MODEL_PKL_PATH / f"{yaml_file.stem}_secrets.pkl"
            result.save_pkl(pkl_path)
        
        for yaml_file in DATASET_VULNERABLE.rglob("*.yaml"):
            result = matcher.scan_file(yaml_file, "vulnerable")
            all_results.append(result)
            vulnerable_results.append(result)
    
    # Scan secure dataset
    print("Scanning secure dataset (Awesome Compose)...")
    if DATASET_SECURE.exists():
        for yaml_file in DATASET_SECURE.rglob("*.yml"):
            result = matcher.scan_file(yaml_file, "secure")
            all_results.append(result)
            secure_results.append(result)
            
            json_path = MODEL_JSON_PATH / f"{yaml_file.stem}_secrets.json"
            result.save_json(json_path)
            
            pkl_path = MODEL_PKL_PATH / f"{yaml_file.stem}_secrets.pkl"
            result.save_pkl(pkl_path)
        
        for yaml_file in DATASET_SECURE.rglob("*.yaml"):
            result = matcher.scan_file(yaml_file, "secure")
            all_results.append(result)
            secure_results.append(result)
    
    # Scan test cases
    print("Scanning test cases...")
    if DATASET_TESTCASES.exists():
        for yaml_file in DATASET_TESTCASES.rglob("*.yml"):
            result = matcher.scan_file(yaml_file, "testcase")
            all_results.append(result)
            
            json_path = MODEL_JSON_PATH / f"{yaml_file.stem}_secrets.json"
            result.save_json(json_path)
            
            pkl_path = MODEL_PKL_PATH / f"{yaml_file.stem}_secrets.pkl"
            result.save_pkl(pkl_path)
    
    # Generate visualizations
    if all_results:
        print("\nGenerating visualizations...")
        generate_visualizations(all_results)
    
    # Calculate statistics
    vuln_secret_count = sum(len(r.secrets) for r in vulnerable_results)
    secure_secret_count = sum(len(r.secrets) for r in secure_results)
    
    type_counts = defaultdict(int)
    for result in all_results:
        for secret in result.secrets:
            type_counts[secret.secret_type] += 1
    
    # Save training summary
    summary = {
        "algorithm": "Algorithm 4: Pattern Matcher (Secret Detection)",
        "training_timestamp": datetime.now().isoformat(),
        "datasets_scanned": {
            "vulnerable": len(vulnerable_results),
            "secure": len(secure_results),
            "total": len(all_results)
        },
        "secrets_found": {
            "vulnerable_dataset": vuln_secret_count,
            "secure_dataset": secure_secret_count,
            "by_type": dict(type_counts)
        },
        "patterns_used": {
            "password": len(matcher.PATTERNS["password"]),
            "api_key": len(matcher.PATTERNS["api_key"]),
            "private_key": len(matcher.PATTERNS["private_key"]),
            "token": len(matcher.PATTERNS["token"]),
            "connection_string": len(matcher.PATTERNS["connection_string"])
        },
        "entropy_thresholds": {
            "high_confidence": "> 4.5",
            "medium_confidence": "3.0 - 4.5",
            "low_confidence": "< 3.0"
        },
        "output_paths": {
            "json_models": str(MODEL_JSON_PATH),
            "pkl_models": str(MODEL_PKL_PATH),
            "images": str(IMAGES_PATH)
        }
    }
    
    with open(MODEL_JSON_PATH / "training_stats.json", 'w') as f:
        json.dump(summary, f, indent=2)
    
    print("\nTraining Complete")
    print("=" * 60)
    print(f"Files scanned: {len(all_results)}")
    print(f"Secrets found in vulnerable dataset: {vuln_secret_count}")
    print(f"Secrets found in secure dataset: {secure_secret_count}")
    print(f"\nBy type:")
    for secret_type, count in sorted(type_counts.items(), key=lambda x: x[1], reverse=True):
        print(f"  {secret_type}: {count}")
    print(f"\nModels saved to:")
    print(f"  JSON: {MODEL_JSON_PATH}")
    print(f"  PKL: {MODEL_PKL_PATH}")
    print(f"  Images: {IMAGES_PATH}")
    
    return summary


def main():
    """Main entry point for training Algorithm 4."""
    return train_algorithm4()


if __name__ == "__main__":
    main()
