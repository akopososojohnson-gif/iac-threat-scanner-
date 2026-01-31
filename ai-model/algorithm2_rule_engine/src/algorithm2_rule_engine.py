#!/usr/bin/env python3
"""
Algorithm 2: Rule Engine
Academic Implementation for IaC Threat Modeling Scanner

Applies logical security rules to graph structures using deterministic
pattern matching. Replaces PyDatalog with pure Python for Python 3.12
compatibility while maintaining explainable rule-based inference.
"""

import json
import pickle
import re
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass, field
from datetime import datetime
import networkx as nx
from collections import defaultdict


# Dataset paths
DATASET_VULNERABLE = Path("/home/israel/Desktop/ai assigment/iac-threat-scanner/datasets/vulnerable")
DATASET_TESTCASES = Path("/home/israel/Desktop/ai assigment/iac-threat-scanner/datasets/testcases")

# Model paths from Algorithm 1
ALGO1_MODEL_PATH = Path("/home/israel/Desktop/ai assigment/iac-threat-scanner/ai-model/algorithm1_yaml_parser_graph_constructor/model/json")

# Output paths
MODEL_JSON_PATH = Path("/home/israel/Desktop/ai assigment/iac-threat-scanner/ai-model/algorithm2_rule_engine/model/json")
MODEL_PKL_PATH = Path("/home/israel/Desktop/ai assigment/iac-threat-scanner/ai-model/algorithm2_rule_engine/model/pkl")
IMAGES_PATH = Path("/home/israel/Desktop/ai assigment/iac-threat-scanner/ai-model/algorithm2_rule_engine/images")


@dataclass
class RuleFinding:
    """Represents a security finding from rule analysis."""
    rule_id: str
    category: str
    title: str
    description: str
    service_name: str
    severity: str
    evidence: Dict[str, Any]
    remediation: str
    cwe_id: str
    confidence: float = 1.0


@dataclass
class RuleSetResults:
    """Container for rule engine results."""
    filename: str
    source: str
    findings: List[RuleFinding]
    rule_statistics: Dict[str, int]
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return {
            "metadata": {
                "filename": self.filename,
                "source": self.source,
                "generated_at": datetime.now().isoformat()
            },
            "findings": [
                {
                    "rule_id": f.rule_id,
                    "category": f.category,
                    "title": f.title,
                    "description": f.description,
                    "service_name": f.service_name,
                    "severity": f.severity,
                    "evidence": f.evidence,
                    "remediation": f.remediation,
                    "cwe_id": f.cwe_id,
                    "confidence": f.confidence
                }
                for f in self.findings
            ],
            "statistics": {
                "total_findings": len(self.findings),
                "by_severity": self._count_by_severity(),
                "by_category": self._count_by_category(),
                "by_rule": self.rule_statistics
            }
        }
    
    def _count_by_severity(self) -> Dict[str, int]:
        """Count findings by severity level."""
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts
    
    def _count_by_category(self) -> Dict[str, int]:
        """Count findings by category."""
        counts = {}
        for f in self.findings:
            counts[f.category] = counts.get(f.category, 0) + 1
        return counts
    
    def save_json(self, filepath: Path):
        """Save results to JSON."""
        with open(filepath, 'w') as f:
            json.dump(self.to_dict(), f, indent=2)
    
    def save_pkl(self, filepath: Path):
        """Save results to pickle."""
        with open(filepath, 'wb') as f:
            pickle.dump(self, f)


class SecurityRuleEngine:
    """
    Algorithm 2: Rule Engine for IaC Security Analysis
    
    Applies 15 security rules across 5 categories:
    - Privilege Escalation (3 rules)
    - Information Disclosure (4 rules)
    - Credential Exposure (3 rules)
    - Denial of Service (2 rules)
    - Supply Chain (3 rules)
    
    Datasets:
    - Vulhub: Primary training dataset for rule validation
    - Test cases: WebGoat, DVWA, Juice Shop for labeled validation
    """
    
    # CWE mappings for academic credibility
    CWE_MAPPINGS = {
        "CWE-250": "Execution with Unnecessary Privileges",
        "CWE-260": "Password in Configuration File",
        "CWE-311": "Missing Encryption of Sensitive Data",
        "CWE-319": "Cleartext Transmission of Sensitive Information",
        "CWE-489": "Active Debug Code",
        "CWE-502": "Deserialization of Untrusted Data",
        "CWE-798": "Use of Hard-coded Credentials",
        "CWE-829": "Inclusion of Functionality from Untrusted Control Sphere",
        "CWE-1104": "Use of Unmaintained Third Party Components",
        "CWE-770": "Allocation of Resources Without Limits or Throttling"
    }
    
    def __init__(self):
        self.findings: List[RuleFinding] = []
        self.rule_stats: Dict[str, int] = {}
        self.current_graph: Optional[nx.DiGraph] = None
        self.current_source: str = ""
        self.current_filename: str = ""
    
    def load_graph_from_json(self, json_path: Path) -> nx.DiGraph:
        """Load graph from Algorithm 1 JSON output."""
        with open(json_path, 'r') as f:
            data = json.load(f)
        
        graph = nx.DiGraph()
        
        # Add nodes
        for node_data in data.get("nodes", []):
            node_id = node_data.pop("id")
            node_type = node_data.pop("type", "unknown")
            graph.add_node(node_id, node_type=node_type, **node_data)
        
        # Add edges
        for edge_data in data.get("edges", []):
            source = edge_data.pop("source")
            target = edge_data.pop("target")
            graph.add_edge(source, target, **edge_data)
        
        return graph
    
    def analyze(self, graph: nx.DiGraph, filename: str, source: str) -> RuleSetResults:
        """
        Apply all security rules to a graph.
        
        Args:
            graph: NetworkX graph from Algorithm 1
            filename: Name of the source file
            source: Dataset source (vulnerable, secure, testcase)
        """
        self.findings = []
        self.current_graph = graph
        self.current_source = source
        self.current_filename = filename
        
        # Apply all rule categories
        self._apply_privilege_escalation_rules()
        self._apply_information_disclosure_rules()
        self._apply_credential_exposure_rules()
        self._apply_dos_rules()
        self._apply_supply_chain_rules()
        
        return RuleSetResults(
            filename=filename,
            source=source,
            findings=self.findings,
            rule_statistics=self.rule_stats
        )
    
    def _add_finding(self, **kwargs):
        """Add a finding and update statistics."""
        finding = RuleFinding(**kwargs)
        self.findings.append(finding)
        self.rule_stats[finding.rule_id] = self.rule_stats.get(finding.rule_id, 0) + 1
    
    # ==================== PRIVILEGE ESCALATION RULES ====================
    
    def _apply_privilege_escalation_rules(self):
        """Apply RULE-001 through RULE-003."""
        self._rule_001_privileged_mode()
        self._rule_002_root_user()
        self._rule_003_dangerous_capabilities()
    
    def _rule_001_privileged_mode(self):
        """RULE-001: Container running in privileged mode."""
        for node, attrs in self.current_graph.nodes(data=True):
            if attrs.get("node_type") != "service":
                continue
            
            if attrs.get("privileged"):
                self._add_finding(
                    rule_id="RULE-001",
                    category="privilege_escalation",
                    title="Container Running in Privileged Mode",
                    description=f"Service '{node}' runs with privileged: true, granting full host access",
                    service_name=node,
                    severity="CRITICAL",
                    evidence={"privileged": True, "image": attrs.get("image")},
                    remediation="Remove 'privileged: true' and use 'cap_add' for specific capabilities only",
                    cwe_id="CWE-250"
                )
    
    def _rule_002_root_user(self):
        """RULE-002: Container running as root user."""
        for node, attrs in self.current_graph.nodes(data=True):
            if attrs.get("node_type") != "service":
                continue
            
            user = attrs.get("user", "root")
            if user in ["root", "0", None, ""]:
                self._add_finding(
                    rule_id="RULE-002",
                    category="privilege_escalation",
                    title="Container Running as Root User",
                    description=f"Service '{node}' does not specify a non-root user",
                    service_name=node,
                    severity="HIGH",
                    evidence={"user": user, "image": attrs.get("image")},
                    remediation="Add 'user: <non-root-uid>' to the service configuration",
                    cwe_id="CWE-250"
                )
    
    def _rule_003_dangerous_capabilities(self):
        """RULE-003: Dangerous Linux capabilities added."""
        dangerous_caps = ["ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE"]
        
        for node, attrs in self.current_graph.nodes(data=True):
            if attrs.get("node_type") != "service":
                continue
            
            caps = attrs.get("capabilities", [])
            for cap in caps:
                if cap.upper() in dangerous_caps:
                    self._add_finding(
                        rule_id="RULE-003",
                        category="privilege_escalation",
                        title=f"Dangerous Capability Added: {cap}",
                        description=f"Service '{node}' has capability '{cap}' which can lead to container escape",
                        service_name=node,
                        severity="HIGH",
                        evidence={"cap_add": caps},
                        remediation=f"Remove '{cap}' from cap_add unless absolutely necessary",
                        cwe_id="CWE-250"
                    )
    
    # ==================== INFORMATION DISCLOSURE RULES ====================
    
    def _apply_information_disclosure_rules(self):
        """Apply RULE-004 through RULE-007."""
        self._rule_004_exposed_databases()
        self._rule_005_sensitive_file_mounts()
        self._rule_006_debug_mode()
        self._rule_007_source_code_mounts()
    
    def _rule_004_exposed_databases(self):
        """RULE-004: Database exposed without authentication."""
        sensitive_ports = {
            3306: "MySQL", 5432: "PostgreSQL", 27017: "MongoDB",
            6379: "Redis", 9200: "Elasticsearch", 1433: "MSSQL", 1521: "Oracle"
        }
        
        for node, attrs in self.current_graph.nodes(data=True):
            if attrs.get("node_type") != "service":
                continue
            
            ports = attrs.get("ports", [])
            for port_mapping in ports:
                if ":" not in port_mapping:
                    continue
                
                try:
                    host_port = int(port_mapping.split(":")[0].split("/")[0])
                    if host_port in sensitive_ports:
                        self._add_finding(
                            rule_id="RULE-004",
                            category="information_disclosure",
                            title=f"{sensitive_ports[host_port]} Database Exposed to Host",
                            description=f"Service '{node}' exposes {sensitive_ports[host_port]} port {host_port} to the host network",
                            service_name=node,
                            severity="CRITICAL",
                            evidence={"port_mapping": port_mapping, "image": attrs.get("image")},
                            remediation="Remove port binding or restrict to localhost (127.0.0.1:port:port)",
                            cwe_id="CWE-319"
                        )
                except ValueError:
                    continue
    
    def _rule_005_sensitive_file_mounts(self):
        """RULE-005: Sensitive host files mounted."""
        sensitive_paths = ["/etc/shadow", "/etc/passwd", "/var/run/docker.sock", ".env", ".ssh", ".aws"]
        
        for node, attrs in self.current_graph.nodes(data=True):
            if attrs.get("node_type") != "service":
                continue
            
            volumes = attrs.get("volumes", [])
            for volume in volumes:
                for path in sensitive_paths:
                    if path in str(volume):
                        self._add_finding(
                            rule_id="RULE-005",
                            category="information_disclosure",
                            title="Sensitive Host Path Mounted",
                            description=f"Service '{node}' mounts sensitive path '{path}'",
                            service_name=node,
                            severity="HIGH",
                            evidence={"volume": volume},
                            remediation=f"Remove mount for '{path}' or use read-only (:ro) if necessary",
                            cwe_id="CWE-311"
                        )
    
    def _rule_006_debug_mode(self):
        """RULE-006: Debug mode enabled in production."""
        for node, attrs in self.current_graph.nodes(data=True):
            if attrs.get("node_type") != "service":
                continue
            
            env = attrs.get("environment", {})
            debug_vars = ["DEBUG", "NODE_ENV", "RAILS_ENV", "FLASK_ENV"]
            
            for var in debug_vars:
                if var in env:
                    value = str(env[var]).lower()
                    if value in ["1", "true", "yes", "development", "dev", "debug"]:
                        self._add_finding(
                            rule_id="RULE-006",
                            category="information_disclosure",
                            title="Debug Mode Enabled",
                            description=f"Service '{node}' has {var}={env[var]} which may expose sensitive information",
                            service_name=node,
                            severity="MEDIUM",
                            evidence={"env_var": var, "value": env[var]},
                            remediation=f"Set {var}=production for production deployments",
                            cwe_id="CWE-489"
                        )
    
    def _rule_007_source_code_mounts(self):
        """RULE-007: Source code directory mounted."""
        for node, attrs in self.current_graph.nodes(data=True):
            if attrs.get("node_type") != "service":
                continue
            
            volumes = attrs.get("volumes", [])
            for volume in volumes:
                if str(volume).startswith(".:") or str(volume).startswith("./:"):
                    self._add_finding(
                        rule_id="RULE-007",
                        category="information_disclosure",
                        title="Source Code Directory Mounted",
                        description=f"Service '{node}' mounts current directory (.) which may expose source code",
                        service_name=node,
                        severity="LOW",
                        evidence={"volume": volume},
                        remediation="Use a specific subdirectory or remove the bind mount in production",
                        cwe_id="CWE-538"
                    )
    
    # ==================== CREDENTIAL EXPOSURE RULES ====================
    
    def _apply_credential_exposure_rules(self):
        """Apply RULE-008 through RULE-010."""
        self._rule_008_hardcoded_passwords()
        self._rule_009_api_keys()
        self._rule_010_connection_strings()
    
    def _rule_008_hardcoded_passwords(self):
        """RULE-008: Hardcoded passwords in environment variables."""
        password_patterns = ["PASSWORD", "PASSWD", "PWD", "SECRET", "KEY"]
        
        for node, attrs in self.current_graph.nodes(data=True):
            if attrs.get("node_type") != "service":
                continue
            
            env = attrs.get("environment", {})
            for key, value in env.items():
                key_upper = key.upper()
                for pattern in password_patterns:
                    if pattern in key_upper:
                        if value and not value.startswith("$") and len(value) > 3:
                            if value.lower() not in ["changeme", "password", "secret", "admin", "123456"]:
                                self._add_finding(
                                    rule_id="RULE-008",
                                    category="credential_exposure",
                                    title="Hardcoded Credential in Environment",
                                    description=f"Service '{node}' has hardcoded value for {key}",
                                    service_name=node,
                                    severity="CRITICAL",
                                    evidence={"env_var": key, "value_preview": value[:10] + "..."},
                                    remediation="Use Docker secrets or environment file with ${VAR} syntax",
                                    cwe_id="CWE-798"
                                )
    
    def _rule_009_api_keys(self):
        """RULE-009: API keys in configuration."""
        api_patterns = ["API_KEY", "APIKEY", "ACCESS_KEY", "SECRET_KEY"]
        
        for node, attrs in self.current_graph.nodes(data=True):
            if attrs.get("node_type") != "service":
                continue
            
            env = attrs.get("environment", {})
            for key in env.keys():
                key_upper = key.upper()
                for pattern in api_patterns:
                    if pattern in key_upper:
                        self._add_finding(
                            rule_id="RULE-009",
                            category="credential_exposure",
                            title="API Key in Configuration",
                            description=f"Service '{node}' has potential API key in {key}",
                            service_name=node,
                            severity="HIGH",
                            evidence={"env_var": key},
                            remediation="Use Docker secrets or external vault for API keys",
                            cwe_id="CWE-798"
                        )
    
    def _rule_010_connection_strings(self):
        """RULE-010: Database connection strings with credentials."""
        for node, attrs in self.current_graph.nodes(data=True):
            if attrs.get("node_type") != "service":
                continue
            
            env = attrs.get("environment", {})
            for key, value in env.items():
                if "://" in str(value) and "@" in str(value):
                    if any(proto in str(value) for proto in ["mongodb", "mysql", "postgres", "redis"]):
                        self._add_finding(
                            rule_id="RULE-010",
                            category="credential_exposure",
                            title="Database Connection String with Credentials",
                            description=f"Service '{node}' has connection string with embedded credentials",
                            service_name=node,
                            severity="CRITICAL",
                            evidence={"env_var": key, "connection_type": "database"},
                            remediation="Use connection string without password, provide via secrets instead",
                            cwe_id="CWE-798"
                        )
    
    # ==================== DENIAL OF SERVICE RULES ====================
    
    def _apply_dos_rules(self):
        """Apply RULE-011 and RULE-012."""
        self._rule_011_missing_resource_limits()
        self._rule_012_management_interfaces()
    
    def _rule_011_missing_resource_limits(self):
        """RULE-011: No resource limits defined."""
        for node, attrs in self.current_graph.nodes(data=True):
            if attrs.get("node_type") != "service":
                continue
            
            if not attrs.get("has_resource_limits"):
                self._add_finding(
                    rule_id="RULE-011",
                    category="denial_of_service",
                    title="No Resource Limits Defined",
                    description=f"Service '{node}' has no CPU/memory limits, allowing resource exhaustion",
                    service_name=node,
                    severity="MEDIUM",
                    evidence={"has_resource_limits": False},
                    remediation="Add deploy.resources.limits (cpu, memory) to the service",
                    cwe_id="CWE-770"
                )
    
    def _rule_012_management_interfaces(self):
        """RULE-012: Management interface exposed."""
        mgmt_ports = [22, 2222, 8080, 8443, 9000, 9090]
        
        for node, attrs in self.current_graph.nodes(data=True):
            if attrs.get("node_type") != "service":
                continue
            
            ports = attrs.get("ports", [])
            for port_mapping in ports:
                try:
                    host_port = int(port_mapping.split(":")[0].split("/")[0])
                    if host_port in mgmt_ports:
                        self._add_finding(
                            rule_id="RULE-012",
                            category="denial_of_service",
                            title=f"Management Interface Exposed (Port {host_port})",
                            description=f"Service '{node}' exposes management port {host_port}",
                            service_name=node,
                            severity="MEDIUM",
                            evidence={"port": host_port},
                            remediation="Restrict management interfaces to internal network or VPN only",
                            cwe_id="CWE-419"
                        )
                except (ValueError, IndexError):
                    continue
    
    # ==================== SUPPLY CHAIN RULES ====================
    
    def _apply_supply_chain_rules(self):
        """Apply RULE-013 through RULE-015."""
        self._rule_013_latest_tags()
        self._rule_014_deprecated_images()
        self._rule_015_untrusted_registries()
    
    def _rule_013_latest_tags(self):
        """RULE-013: Using latest tag for images."""
        for node, attrs in self.current_graph.nodes(data=True):
            if attrs.get("node_type") != "service":
                continue
            
            image = attrs.get("image", "")
            if image and (":latest" in image or ":" not in image):
                self._add_finding(
                    rule_id="RULE-013",
                    category="supply_chain",
                    title="Non-deterministic Image Tag (latest)",
                    description=f"Service '{node}' uses image '{image}' without specific version tag",
                    service_name=node,
                    severity="MEDIUM",
                    evidence={"image": image},
                    remediation="Use specific version tag (e.g., node:18.17.0 instead of node:latest)",
                    cwe_id="CWE-1104"
                )
    
    def _rule_014_deprecated_images(self):
        """RULE-014: Using deprecated/EOL base images."""
        deprecated = {
            "node:12": "Node.js 12 is EOL",
            "node:14": "Node.js 14 is EOL",
            "node:15": "Node.js 15 is EOL",
            "python:2.7": "Python 2.7 is EOL",
            "python:3.5": "Python 3.5 is EOL",
            "python:3.6": "Python 3.6 is EOL",
            "ruby:2.5": "Ruby 2.5 is EOL",
            "ruby:2.6": "Ruby 2.6 is EOL",
            "openjdk:8": "OpenJDK 8 is outdated"
        }
        
        for node, attrs in self.current_graph.nodes(data=True):
            if attrs.get("node_type") != "service":
                continue
            
            image = attrs.get("image", "")
            for dep_image, message in deprecated.items():
                if dep_image in image:
                    self._add_finding(
                        rule_id="RULE-014",
                        category="supply_chain",
                        title="Deprecated Base Image",
                        description=f"Service '{node}': {message}",
                        service_name=node,
                        severity="MEDIUM",
                        evidence={"image": image},
                        remediation="Upgrade to a supported version of the base image",
                        cwe_id="CWE-1104"
                    )
    
    def _rule_015_untrusted_registries(self):
        """RULE-015: Image from untrusted registry."""
        trusted_registries = ["docker.io/library/", "ghcr.io/", "gcr.io/", "amazonaws.com/"]
        
        for node, attrs in self.current_graph.nodes(data=True):
            if attrs.get("node_type") != "service":
                continue
            
            image = attrs.get("image", "")
            if image and "/" in image:
                is_trusted = any(trusted in image for trusted in trusted_registries)
                if not is_trusted and "." in image.split("/")[0]:
                    self._add_finding(
                        rule_id="RULE-015",
                        category="supply_chain",
                        title="Image from Custom Registry",
                        description=f"Service '{node}' uses image from non-standard registry",
                        service_name=node,
                        severity="LOW",
                        evidence={"image": image},
                        remediation="Verify the registry is trusted and images are signed",
                        cwe_id="CWE-829"
                    )


def generate_visualizations(all_results: List[RuleSetResults]):
    """Generate summary visualizations for rule engine results."""
    fig, axes = plt.subplots(2, 2, figsize=(14, 10))
    fig.suptitle('Algorithm 2: Rule Engine Analysis Summary', fontsize=16, fontweight='bold')
    
    # 1. Findings by severity
    ax1 = axes[0, 0]
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for result in all_results:
        for finding in result.findings:
            severity_counts[finding.severity] += 1
    
    colors = ['#dc2626', '#ea580c', '#ca8a04', '#16a34a']
    ax1.bar(severity_counts.keys(), severity_counts.values(), color=colors)
    ax1.set_title('Findings by Severity')
    ax1.set_ylabel('Count')
    
    # 2. Findings by category
    ax2 = axes[0, 1]
    category_counts = defaultdict(int)
    for result in all_results:
        for finding in result.findings:
            category_counts[finding.category] += 1
    
    ax2.barh(list(category_counts.keys()), list(category_counts.values()), color='#3b82f6')
    ax2.set_title('Findings by Category')
    ax2.set_xlabel('Count')
    
    # 3. Top rules triggered
    ax3 = axes[1, 0]
    rule_counts = defaultdict(int)
    for result in all_results:
        for finding in result.findings:
            rule_counts[finding.rule_id] += 1
    
    top_rules = sorted(rule_counts.items(), key=lambda x: x[1], reverse=True)[:8]
    if top_rules:
        ax3.bar([r[0] for r in top_rules], [r[1] for r in top_rules], color='#8b5cf6')
        ax3.set_title('Top 8 Rules Triggered')
        ax3.set_ylabel('Count')
        plt.setp(ax3.xaxis.get_majorticklabels(), rotation=45, ha='right')
    
    # 4. Findings by dataset source
    ax4 = axes[1, 1]
    source_counts = defaultdict(int)
    for result in all_results:
        source_counts[result.source] += len(result.findings)
    
    ax4.pie(source_counts.values(), labels=source_counts.keys(), autopct='%1.1f%%',
            colors=['#ef4444', '#22c55e', '#3b82f6'])
    ax4.set_title('Findings by Dataset Source')
    
    plt.tight_layout()
    plt.savefig(IMAGES_PATH / 'algorithm2_summary.png', dpi=150, 
                facecolor='white', edgecolor='none')
    plt.close()
    
    print(f"Summary visualization saved to: {IMAGES_PATH / 'algorithm2_summary.png'}")


def train_algorithm2():
    """
    Train Algorithm 2 by applying rules to all graphs from Algorithm 1.
    
    Uses datasets:
    - Vulhub findings: Primary training for rule validation
    - Test cases: Labeled validation (WebGoat, DVWA, Juice Shop)
    """
    print("Algorithm 2: Rule Engine")
    print("=" * 60)
    
    # Create output directories
    MODEL_JSON_PATH.mkdir(parents=True, exist_ok=True)
    MODEL_PKL_PATH.mkdir(parents=True, exist_ok=True)
    IMAGES_PATH.mkdir(parents=True, exist_ok=True)
    
    engine = SecurityRuleEngine()
    all_results: List[RuleSetResults] = []
    
    # Load graphs from Algorithm 1 (JSON format)
    if not ALGO1_MODEL_PATH.exists():
        print(f"Error: Algorithm 1 models not found at {ALGO1_MODEL_PATH}")
        print("Please run Algorithm 1 training first.")
        return
    
    graph_files = list(ALGO1_MODEL_PATH.glob("*_graph.json"))
    print(f"\nLoading {len(graph_files)} graphs from Algorithm 1...")
    
    for graph_file in graph_files:
        try:
            # Load graph from JSON
            graph = engine.load_graph_from_json(graph_file)
            
            # Extract source from filename or content
            with open(graph_file, 'r') as f:
                data = json.load(f)
            source = data.get("metadata", {}).get("source", "unknown")
            filename = data.get("metadata", {}).get("filename", graph_file.stem)
            
            # Apply rules
            results = engine.analyze(
                graph=graph,
                filename=filename,
                source=source
            )
            
            all_results.append(results)
            
            # Save individual results
            json_path = MODEL_JSON_PATH / f"{filename.replace('.', '_')}_findings.json"
            results.save_json(json_path)
            
            pkl_path = MODEL_PKL_PATH / f"{filename.replace('.', '_')}_findings.pkl"
            results.save_pkl(pkl_path)
            
        except Exception as e:
            print(f"Error processing {graph_file}: {e}")
    
    # Generate visualizations
    if all_results:
        print("\nGenerating visualizations...")
        generate_visualizations(all_results)
    
    # Calculate aggregate statistics
    total_findings = sum(len(r.findings) for r in all_results)
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    category_counts = {}
    
    for result in all_results:
        for finding in result.findings:
            severity_counts[finding.severity] = severity_counts.get(finding.severity, 0) + 1
            category_counts[finding.category] = category_counts.get(finding.category, 0) + 1
    
    # Save training summary
    summary = {
        "algorithm": "Algorithm 2: Rule Engine",
        "training_timestamp": datetime.now().isoformat(),
        "total_graphs_analyzed": len(all_results),
        "total_findings": total_findings,
        "findings_by_severity": severity_counts,
        "findings_by_category": category_counts,
        "rules_applied": 15,
        "rule_categories": [
            "privilege_escalation",
            "information_disclosure",
            "credential_exposure",
            "denial_of_service",
            "supply_chain"
        ],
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
    print(f"Graphs analyzed: {len(all_results)}")
    print(f"Total findings: {total_findings}")
    print(f"  CRITICAL: {severity_counts['CRITICAL']}")
    print(f"  HIGH: {severity_counts['HIGH']}")
    print(f"  MEDIUM: {severity_counts['MEDIUM']}")
    print(f"  LOW: {severity_counts['LOW']}")
    print(f"\nModels saved to:")
    print(f"  JSON: {MODEL_JSON_PATH}")
    print(f"  PKL: {MODEL_PKL_PATH}")
    print(f"  Images: {IMAGES_PATH}")
    
    return summary


def main():
    """Main entry point for training Algorithm 2."""
    return train_algorithm2()


if __name__ == "__main__":
    main()
