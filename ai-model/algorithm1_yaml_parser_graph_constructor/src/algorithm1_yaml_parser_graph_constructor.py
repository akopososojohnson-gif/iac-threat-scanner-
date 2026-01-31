#!/usr/bin/env python3
"""
Algorithm 1: YAML Parser and Graph Constructor
Academic Implementation for IaC Threat Modeling Scanner

This algorithm converts Infrastructure-as-Code (IaC) files into analyzable 
graph structures using NetworkX, enabling systematic security analysis through
graph-based vulnerability detection.
"""

import yaml
import networkx as nx
import json
import os
import pickle
import matplotlib
matplotlib.use('Agg')  # Non-interactive backend
import matplotlib.pyplot as plt
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass, field
from datetime import datetime


# Dataset paths
DATASET_VULNERABLE = Path("/home/israel/Desktop/ai assigment/iac-threat-scanner/datasets/vulnerable")
DATASET_SECURE = Path("/home/israel/Desktop/ai assigment/iac-threat-scanner/datasets/secure")
DATASET_TESTCASES = Path("/home/israel/Desktop/ai assigment/iac-threat-scanner/datasets/testcases")

# Model output paths
MODEL_JSON_PATH = Path("/home/israel/Desktop/ai assigment/iac-threat-scanner/ai-model/algorithm1_yaml_parser_graph_constructor/model/json")
MODEL_PKL_PATH = Path("/home/israel/Desktop/ai assigment/iac-threat-scanner/ai-model/algorithm1_yaml_parser_graph_constructor/model/pkl")
IMAGES_PATH = Path("/home/israel/Desktop/ai assigment/iac-threat-scanner/ai-model/algorithm1_yaml_parser_graph_constructor/images")


@dataclass
class ParsedIaC:
    """Represents a parsed IaC file with metadata."""
    filename: str
    source: str  # vulnerable, secure, testcase
    file_type: str  # docker-compose, kubernetes
    services: Dict[str, Any]
    networks: Dict[str, Any]
    volumes: Dict[str, Any]
    raw_content: str
    parse_timestamp: str


@dataclass
class SecurityGraph:
    """Container for the constructed security graph."""
    filename: str
    source: str
    graph: nx.DiGraph
    statistics: Dict[str, int]
    
    def to_dict(self) -> Dict[str, Any]:
        """Serialize graph to dictionary format for JSON export."""
        return {
            "metadata": {
                "filename": self.filename,
                "source": self.source,
                "generated_at": datetime.now().isoformat()
            },
            "nodes": [
                {
                    "id": node,
                    "type": data.get("node_type", "unknown"),
                    **{k: v for k, v in data.items() if k != "node_type"}
                }
                for node, data in self.graph.nodes(data=True)
            ],
            "edges": [
                {
                    "source": u,
                    "target": v,
                    **data
                }
                for u, v, data in self.graph.edges(data=True)
            ],
            "statistics": self.statistics
        }
    
    def save_json(self, filepath: Path):
        """Export graph to JSON file."""
        with open(filepath, 'w') as f:
            json.dump(self.to_dict(), f, indent=2)
    
    def save_pkl(self, filepath: Path):
        """Export graph to pickle file."""
        with open(filepath, 'wb') as f:
            pickle.dump(self, f)


class YAMLParserGraphConstructor:
    """
    Algorithm 1: Converts IaC YAML files into security-analyzable graph structures.
    
    Processes datasets from:
    - datasets/vulnerable/ (Vulhub): Vulnerable configurations for threat detection training
    - datasets/secure/ (Awesome Compose): Secure configurations for control group
    - datasets/testcases/: Labeled test cases (WebGoat, DVWA, Juice Shop)
    """
    
    # Sensitive keywords for data classification
    SENSITIVE_KEYWORDS = {
        "high": ["payment", "credit", "card", "ssn", "pii", "password", "secret", "private_key"],
        "medium": ["postgres", "mysql", "mongo", "redis", "db", "database", "auth", "token", "elasticsearch"]
    }
    
    # Ports indicating sensitive services
    SENSITIVE_PORTS = {
        3306: "mysql", 5432: "postgres", 27017: "mongodb", 6379: "redis",
        9200: "elasticsearch", 5433: "postgres", 1433: "mssql", 1521: "oracle", 9042: "cassandra"
    }
    
    def __init__(self):
        self.parsed_files: List[ParsedIaC] = []
        self.graphs: List[SecurityGraph] = []
        self.dataset_stats: Dict[str, int] = {"vulnerable": 0, "secure": 0, "testcase": 0}
    
    def parse_yaml(self, content: str, filename: str, source: str) -> ParsedIaC:
        """Parse YAML content into structured representation."""
        try:
            data = yaml.safe_load(content)
        except yaml.YAMLError as e:
            raise ValueError(f"Invalid YAML in {filename}: {e}")
        
        if not data:
            raise ValueError(f"Empty YAML file: {filename}")
        
        # Detect file type
        file_type = "docker-compose" if "services" in data else "kubernetes" if "apiVersion" in data else "unknown"
        
        return ParsedIaC(
            filename=filename,
            source=source,
            file_type=file_type,
            services=data.get("services", {}),
            networks=data.get("networks", {}),
            volumes=data.get("volumes", {}),
            raw_content=content,
            parse_timestamp=datetime.now().isoformat()
        )
    
    def extract_service_attributes(self, service_name: str, config: Dict) -> Dict[str, Any]:
        """Extract security-relevant attributes from service configuration."""
        if config is None:
            config = {}
        
        # Parse ports
        ports = self._parse_ports(config.get("ports", []))
        
        # Determine exposure
        exposed, exposure_level = self._determine_exposure(ports)
        
        # Parse environment
        environment = self._parse_environment(config.get("environment", {}))
        
        # Determine sensitivity
        image = config.get("image", "")
        sensitivity = self._determine_sensitivity(service_name, image, ports)
        
        # Check resource limits
        deploy = config.get("deploy", {})
        has_limits = "resources" in deploy and "limits" in deploy.get("resources", {})
        
        return {
            "name": service_name,
            "image": image,
            "exposed": exposed,
            "exposure_level": exposure_level,
            "privileged": config.get("privileged", False),
            "user": config.get("user", "root"),
            "sensitivity": sensitivity,
            "ports": ports,
            "volumes": config.get("volumes", []),
            "environment": environment,
            "networks": self._parse_networks(config.get("networks", [])),
            "capabilities": config.get("cap_add", []),
            "has_resource_limits": has_limits
        }
    
    def _parse_ports(self, ports: List) -> List[str]:
        """Normalize port configurations to string format."""
        result = []
        for port in ports:
            if isinstance(port, str):
                result.append(port)
            elif isinstance(port, dict):
                target = port.get("target", "")
                published = port.get("published", "")
                if published and target:
                    result.append(f"{published}:{target}")
                else:
                    result.append(str(target))
        return result
    
    def _determine_exposure(self, ports: List[str]) -> Tuple[bool, str]:
        """Determine network exposure level from port bindings."""
        if not ports:
            return False, "none"
        
        for port in ports:
            if ":" in port:
                host_port = port.split(":")[0].split("/")[0]
                try:
                    host_port_num = int(host_port)
                    if host_port_num in [80, 443]:
                        return True, "internet"
                    elif host_port_num > 1024:
                        return True, "external"
                    else:
                        return True, "external"
                except ValueError:
                    continue
        
        return False, "internal"
    
    def _parse_environment(self, env: Any) -> Dict[str, str]:
        """Normalize environment variables to dictionary."""
        if isinstance(env, dict):
            return env
        elif isinstance(env, list):
            result = {}
            for item in env:
                if "=" in item:
                    key, value = item.split("=", 1)
                    result[key] = value
                else:
                    result[item] = ""
            return result
        return {}
    
    def _determine_sensitivity(self, name: str, image: str, ports: List[str]) -> str:
        """Classify data sensitivity based on service characteristics."""
        text = f"{name} {image}".lower()
        
        # Check keywords
        for level, keywords in self.SENSITIVE_KEYWORDS.items():
            for keyword in keywords:
                if keyword in text:
                    return level
        
        # Check ports
        for port in ports:
            try:
                port_num = int(port.split(":")[0].split("/")[0])
                if port_num in self.SENSITIVE_PORTS:
                    return "medium"
            except ValueError:
                continue
        
        return "low"
    
    def _parse_networks(self, networks: Any) -> List[str]:
        """Normalize network configuration to list of names."""
        if isinstance(networks, list):
            return networks
        elif isinstance(networks, dict):
            return list(networks.keys())
        return []
    
    def build_graph(self, parsed: ParsedIaC) -> SecurityGraph:
        """Construct NetworkX graph from parsed IaC."""
        graph = nx.DiGraph()
        services_data = parsed.services
        networks_data = parsed.networks
        volumes_data = parsed.volumes
        
        # Add service nodes
        for service_name, config in services_data.items():
            attrs = self.extract_service_attributes(service_name, config)
            
            graph.add_node(
                service_name,
                node_type="service",
                **attrs
            )
        
        # Add network nodes
        for network_name in networks_data.keys():
            graph.add_node(
                network_name,
                node_type="network"
            )
        
        # Add volume nodes
        for volume_name in volumes_data.keys():
            graph.add_node(
                volume_name,
                node_type="volume"
            )
        
        # Add edges
        for service_name, config in services_data.items():
            if not config:
                continue
            
            # Network connections
            networks = self._parse_networks(config.get("networks", []))
            for network in networks:
                if network in graph:
                    graph.add_edge(
                        service_name, network,
                        relation="connects_to",
                        trust_boundary=False
                    )
            
            # Volume mounts
            for volume in config.get("volumes", []):
                vol_name = volume.split(":")[0]
                if vol_name in graph:
                    graph.add_edge(
                        service_name, vol_name,
                        relation="mounts",
                        read_only=":ro" in volume
                    )
            
            # Dependencies
            depends_on = config.get("depends_on", [])
            if isinstance(depends_on, dict):
                depends_on = list(depends_on.keys())
            for dep in depends_on:
                if dep in graph:
                    graph.add_edge(
                        service_name, dep,
                        relation="depends_on"
                    )
        
        # Mark trust boundaries
        self._mark_trust_boundaries(graph)
        
        # Calculate statistics
        stats = {
            "total_nodes": graph.number_of_nodes(),
            "total_edges": graph.number_of_edges(),
            "services": len([n for n, d in graph.nodes(data=True) if d.get("node_type") == "service"]),
            "networks": len([n for n, d in graph.nodes(data=True) if d.get("node_type") == "network"]),
            "volumes": len([n for n, d in graph.nodes(data=True) if d.get("node_type") == "volume"]),
            "exposed_services": len([n for n, d in graph.nodes(data=True) if d.get("exposed")]),
            "privileged_services": len([n for n, d in graph.nodes(data=True) if d.get("privileged")]),
            "high_sensitivity_services": len([n for n, d in graph.nodes(data=True) if d.get("sensitivity") == "high"]),
            "trust_boundaries": len([e for u, v, e in graph.edges(data=True) if e.get("trust_boundary")])
        }
        
        return SecurityGraph(
            filename=parsed.filename,
            source=parsed.source,
            graph=graph,
            statistics=stats
        )
    
    def _mark_trust_boundaries(self, graph: nx.DiGraph):
        """Mark edges that cross trust boundaries."""
        exposed_services = [
            n for n, d in graph.nodes(data=True)
            if d.get("exposed") and d.get("node_type") == "service"
        ]
        
        sensitive_services = [
            n for n, d in graph.nodes(data=True)
            if d.get("sensitivity") in ["medium", "high"]
            and d.get("node_type") == "service"
        ]
        
        for source in exposed_services:
            for target in sensitive_services:
                if nx.has_path(graph, source, target):
                    path = nx.shortest_path(graph, source, target)
                    for i in range(len(path) - 1):
                        if graph.has_edge(path[i], path[i + 1]):
                            graph[path[i]][path[i + 1]]["trust_boundary"] = True
    
    def process_file(self, filepath: Path, source: str) -> Optional[SecurityGraph]:
        """Process a single YAML file."""
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                content = f.read()
            
            parsed = self.parse_yaml(content, filepath.name, source)
            self.parsed_files.append(parsed)
            
            graph = self.build_graph(parsed)
            self.graphs.append(graph)
            self.dataset_stats[source] += 1
            
            return graph
        except Exception as e:
            print(f"Error processing {filepath}: {e}")
            return None
    
    def process_dataset(self, dataset_path: Path, source: str):
        """Process all YAML files in a dataset directory."""
        if not dataset_path.exists():
            print(f"Dataset path not found: {dataset_path}")
            return
        
        for yaml_file in dataset_path.rglob("*.yml"):
            self.process_file(yaml_file, source)
        
        for yaml_file in dataset_path.rglob("*.yaml"):
            self.process_file(yaml_file, source)
    
    def visualize_graph(self, graph: SecurityGraph, output_path: Path):
        """Generate visualization of security graph."""
        plt.figure(figsize=(12, 8))
        
        # Get positions using spring layout
        pos = nx.spring_layout(graph.graph, k=2, iterations=50)
        
        # Color nodes by type and security attributes
        node_colors = []
        for node in graph.graph.nodes():
            attrs = graph.graph.nodes[node]
            if attrs.get("node_type") == "service":
                if attrs.get("exposed"):
                    node_colors.append("#ef4444")  # Red for exposed
                elif attrs.get("sensitivity") == "high":
                    node_colors.append("#f97316")  # Orange for sensitive
                else:
                    node_colors.append("#22c55e")  # Green for internal
            elif attrs.get("node_type") == "network":
                node_colors.append("#3b82f6")  # Blue for networks
            else:
                node_colors.append("#6b7280")  # Gray for volumes
        
        # Draw nodes
        nx.draw_networkx_nodes(graph.graph, pos, node_color=node_colors, 
                               node_size=800, alpha=0.9)
        
        # Draw edges
        edge_colors = []
        for u, v, attrs in graph.graph.edges(data=True):
            if attrs.get("trust_boundary"):
                edge_colors.append("#ef4444")  # Red for trust boundaries
            else:
                edge_colors.append("#64748b")  # Gray for normal edges
        
        nx.draw_networkx_edges(graph.graph, pos, edge_color=edge_colors, 
                               arrows=True, arrowsize=20, width=1.5)
        
        # Draw labels
        nx.draw_networkx_labels(graph.graph, pos, font_size=8, font_color="white")
        
        plt.title(f"Security Graph: {graph.filename}", fontsize=14, fontweight='bold')
        plt.axis('off')
        plt.tight_layout()
        plt.savefig(output_path, dpi=150, bbox_inches='tight', 
                    facecolor='#1e293b', edgecolor='none')
        plt.close()
    
    def generate_summary_visualizations(self):
        """Generate dataset summary visualizations."""
        # Statistics by dataset source
        fig, axes = plt.subplots(2, 2, figsize=(14, 10))
        fig.suptitle('Algorithm 1: Dataset Analysis Summary', fontsize=16, fontweight='bold')
        
        # 1. Files processed by source
        ax1 = axes[0, 0]
        sources = list(self.dataset_stats.keys())
        counts = list(self.dataset_stats.values())
        colors = ['#ef4444', '#22c55e', '#3b82f6']
        ax1.bar(sources, counts, color=colors)
        ax1.set_title('Files Processed by Dataset Source')
        ax1.set_ylabel('Number of Files')
        
        # 2. Node type distribution
        ax2 = axes[0, 1]
        node_types = {"services": 0, "networks": 0, "volumes": 0}
        for graph in self.graphs:
            node_types["services"] += graph.statistics["services"]
            node_types["networks"] += graph.statistics["networks"]
            node_types["volumes"] += graph.statistics["volumes"]
        
        ax2.pie(node_types.values(), labels=node_types.keys(), autopct='%1.1f%%',
                colors=['#22c55e', '#3b82f6', '#6b7280'])
        ax2.set_title('Node Type Distribution')
        
        # 3. Security metrics
        ax3 = axes[1, 0]
        security_metrics = {
            "Exposed": sum(g.statistics["exposed_services"] for g in self.graphs),
            "Privileged": sum(g.statistics["privileged_services"] for g in self.graphs),
            "High Sensitivity": sum(g.statistics["high_sensitivity_services"] for g in self.graphs),
            "Trust Boundaries": sum(g.statistics["trust_boundaries"] for g in self.graphs)
        }
        ax3.bar(security_metrics.keys(), security_metrics.values(), 
                color=['#ef4444', '#f97316', '#eab308', '#8b5cf6'])
        ax3.set_title('Security Metrics Across All Graphs')
        ax3.set_ylabel('Count')
        plt.setp(ax3.xaxis.get_majorticklabels(), rotation=45, ha='right')
        
        # 4. Graph size distribution
        ax4 = axes[1, 1]
        node_counts = [g.statistics["total_nodes"] for g in self.graphs]
        ax4.hist(node_counts, bins=20, color='#3b82f6', edgecolor='white')
        ax4.set_title('Graph Size Distribution (Total Nodes)')
        ax4.set_xlabel('Number of Nodes')
        ax4.set_ylabel('Frequency')
        
        plt.tight_layout()
        plt.savefig(IMAGES_PATH / 'algorithm1_summary.png', dpi=150, 
                    facecolor='white', edgecolor='none')
        plt.close()
        
        print(f"Summary visualization saved to: {IMAGES_PATH / 'algorithm1_summary.png'}")


def train_algorithm1():
    """
    Train Algorithm 1 by processing all datasets.
    
    Datasets used:
    - Vulhub (vulnerable): For extracting vulnerable patterns
    - Awesome Compose (secure): For control group comparison
    - Test cases: For validation
    """
    print("Algorithm 1: YAML Parser and Graph Constructor")
    print("=" * 60)
    
    # Create output directories
    MODEL_JSON_PATH.mkdir(parents=True, exist_ok=True)
    MODEL_PKL_PATH.mkdir(parents=True, exist_ok=True)
    IMAGES_PATH.mkdir(parents=True, exist_ok=True)
    
    algorithm = YAMLParserGraphConstructor()
    
    # Process vulnerable dataset (Vulhub)
    print("\nProcessing vulnerable dataset (Vulhub)...")
    algorithm.process_dataset(DATASET_VULNERABLE, "vulnerable")
    
    # Process secure dataset (Awesome Compose)
    print("Processing secure dataset (Awesome Compose)...")
    algorithm.process_dataset(DATASET_SECURE, "secure")
    
    # Process test cases
    print("Processing test cases...")
    algorithm.process_dataset(DATASET_TESTCASES, "testcase")
    
    # Save all graphs
    print("\nSaving graph models...")
    for graph in algorithm.graphs:
        # Save JSON
        json_path = MODEL_JSON_PATH / f"{graph.filename.replace('.', '_')}_graph.json"
        graph.save_json(json_path)
        
        # Save PKL
        pkl_path = MODEL_PKL_PATH / f"{graph.filename.replace('.', '_')}_graph.pkl"
        graph.save_pkl(pkl_path)
    
    # Generate visualizations
    print("\nGenerating visualizations...")
    algorithm.generate_summary_visualizations()
    
    # Save dataset statistics
    stats = {
        "algorithm": "Algorithm 1: YAML Parser and Graph Constructor",
        "training_timestamp": datetime.now().isoformat(),
        "datasets": algorithm.dataset_stats,
        "total_files_processed": len(algorithm.graphs),
        "total_nodes": sum(g.statistics["total_nodes"] for g in algorithm.graphs),
        "total_edges": sum(g.statistics["total_edges"] for g in algorithm.graphs),
        "output_paths": {
            "json_models": str(MODEL_JSON_PATH),
            "pkl_models": str(MODEL_PKL_PATH),
            "images": str(IMAGES_PATH)
        }
    }
    
    with open(MODEL_JSON_PATH / "training_stats.json", 'w') as f:
        json.dump(stats, f, indent=2)
    
    print("\nTraining Complete")
    print("=" * 60)
    print(f"Files processed: {len(algorithm.graphs)}")
    print(f"  - Vulnerable: {algorithm.dataset_stats['vulnerable']}")
    print(f"  - Secure: {algorithm.dataset_stats['secure']}")
    print(f"  - Test cases: {algorithm.dataset_stats['testcase']}")
    print(f"\nModels saved to:")
    print(f"  JSON: {MODEL_JSON_PATH}")
    print(f"  PKL: {MODEL_PKL_PATH}")
    print(f"  Images: {IMAGES_PATH}")
    
    return stats


def main():
    """Main entry point for training Algorithm 1."""
    return train_algorithm1()


if __name__ == "__main__":
    main()
