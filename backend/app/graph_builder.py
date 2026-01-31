"""
Graph Construction using NetworkX
Builds a graph representation of IaC for analysis
"""
import networkx as nx
from typing import Dict, List, Any, Optional
from .parser import ParsedIaC, ServiceConfig, NetworkConfig, VolumeConfig


class GraphBuilder:
    """
    Builds a NetworkX graph from parsed IaC
    Nodes: Services, Networks, Volumes
    Edges: Relationships (connects_to, mounts, depends_on)
    """
    
    def __init__(self):
        self.graph = None
    
    def build(self, parsed: ParsedIaC) -> 'IaCGraph':
        """
        Build graph from parsed IaC
        """
        self.graph = nx.DiGraph()
        
        # Add service nodes
        for name, service in parsed.services.items():
            self._add_service_node(name, service)
        
        # Add network nodes
        for name, network in parsed.networks.items():
            self._add_network_node(name, network)
        
        # Add volume nodes
        for name, volume in parsed.volumes.items():
            self._add_volume_node(name, volume)
        
        # Add edges (relationships)
        self._add_relationships(parsed)
        
        return IaCGraph(self.graph, parsed)
    
    def _add_service_node(self, name: str, service: ServiceConfig):
        """Add a service node with security attributes"""
        
        # Determine exposure level
        exposure = "internal"
        if service.ports:
            # Check if any port is bound to host
            for port in service.ports:
                if ':' in port:
                    exposure = "external"
                    break
        
        # Determine sensitivity
        sensitivity = "low"
        image_lower = (service.image or "").lower()
        name_lower = name.lower()
        
        sensitive_keywords = {
            "high": ["payment", "credit", "card", "ssn", "pii", "password", "secret"],
            "medium": ["postgres", "mysql", "mongo", "redis", "db", "database", "auth"]
        }
        
        for level, keywords in sensitive_keywords.items():
            for kw in keywords:
                if kw in image_lower or kw in name_lower:
                    sensitivity = level
                    break
        
        self.graph.add_node(
            name,
            node_type="service",
            image=service.image,
            exposed=exposure == "external",
            exposure=exposure,
            privileged=service.privileged,
            user=service.user,
            sensitivity=sensitivity,
            ports=service.ports,
            has_volumes=len(service.volumes) > 0,
            restart_policy=service.restart,
            cap_add=service.cap_add,
            cap_drop=service.cap_drop
        )
    
    def _add_network_node(self, name: str, network: NetworkConfig):
        """Add a network node"""
        self.graph.add_node(
            name,
            node_type="network",
            driver=network.driver,
            external=network.external,
            internal=network.internal
        )
    
    def _add_volume_node(self, name: str, volume: VolumeConfig):
        """Add a volume node"""
        self.graph.add_node(
            name,
            node_type="volume",
            driver=volume.driver,
            external=volume.external
        )
    
    def _add_relationships(self, parsed: ParsedIaC):
        """Add edges between nodes"""
        
        for name, service in parsed.services.items():
            # Service -> Network connections
            for net_name in service.networks:
                if net_name in parsed.networks or net_name in self.graph:
                    self.graph.add_edge(
                        name, net_name,
                        relation="connects_to",
                        trust_boundary=False  # Will be updated later
                    )
            
            # Service -> Volume mounts
            for vol in service.volumes:
                # Parse volume string "source:target:options"
                vol_name = vol.split(':')[0]
                if vol_name in parsed.volumes or vol_name in self.graph:
                    self.graph.add_edge(
                        name, vol_name,
                        relation="mounts",
                        read_only=':ro' in vol
                    )
            
            # Service -> Service dependencies
            for dep in service.depends_on:
                if dep in parsed.services:
                    self.graph.add_edge(
                        name, dep,
                        relation="depends_on"
                    )
        
        # Mark trust boundaries (external to internal)
        for node, attrs in self.graph.nodes(data=True):
            if attrs.get('node_type') == 'service' and attrs.get('exposed'):
                # Find paths from this exposed service to databases
                for target, target_attrs in self.graph.nodes(data=True):
                    if target_attrs.get('node_type') == 'service':
                        if target_attrs.get('sensitivity') in ['medium', 'high']:
                            if nx.has_path(self.graph, node, target):
                                # Mark the path as crossing trust boundary
                                path = nx.shortest_path(self.graph, node, target)
                                for i in range(len(path) - 1):
                                    if self.graph.has_edge(path[i], path[i+1]):
                                        self.graph[path[i]][path[i+1]]['trust_boundary'] = True


class IaCGraph:
    """
    Wrapper around NetworkX graph with utility methods
    """
    
    def __init__(self, graph: nx.DiGraph, parsed: ParsedIaC):
        self.graph = graph
        self.parsed = parsed
    
    def get_services(self) -> List[str]:
        """Get all service node names"""
        return [
            n for n, attrs in self.graph.nodes(data=True)
            if attrs.get('node_type') == 'service'
        ]
    
    def get_exposed_services(self) -> List[str]:
        """Get services exposed to external network"""
        return [
            n for n, attrs in self.graph.nodes(data=True)
            if attrs.get('node_type') == 'service' and attrs.get('exposed')
        ]
    
    def get_privileged_services(self) -> List[str]:
        """Get services running in privileged mode"""
        return [
            n for n, attrs in self.graph.nodes(data=True)
            if attrs.get('node_type') == 'service' and attrs.get('privileged')
        ]
    
    def get_root_services(self) -> List[str]:
        """Get services running as root"""
        return [
            n for n, attrs in self.graph.nodes(data=True)
            if attrs.get('node_type') == 'service' 
            and attrs.get('user') in ['root', '0', None]
        ]
    
    def get_data_flow_paths(self) -> List[List[str]]:
        """
        Find all paths from external services to sensitive data stores
        """
        paths = []
        exposed = self.get_exposed_services()
        
        for source in exposed:
            for target, attrs in self.graph.nodes(data=True):
                if attrs.get('sensitivity') in ['medium', 'high']:
                    try:
                        path = nx.shortest_path(self.graph, source, target)
                        paths.append(path)
                    except nx.NetworkXNoPath:
                        continue
        
        return paths
    
    def to_dict(self) -> Dict[str, Any]:
        """
        Convert graph to dictionary for JSON serialization
        """
        return {
            "nodes": [
                {
                    "id": node,
                    **attrs
                }
                for node, attrs in self.graph.nodes(data=True)
            ],
            "edges": [
                {
                    "source": u,
                    "target": v,
                    **attrs
                }
                for u, v, attrs in self.graph.edges(data=True)
            ],
            "statistics": {
                "total_nodes": self.graph.number_of_nodes(),
                "total_edges": self.graph.number_of_edges(),
                "services": len(self.get_services()),
                "exposed_services": len(self.get_exposed_services()),
                "privileged_services": len(self.get_privileged_services())
            }
        }
    
    def to_dot(self) -> str:
        """
        Generate Graphviz DOT format for visualization
        """
        lines = ["digraph G {"]
        lines.append("  rankdir=TB;")
        lines.append("  node [shape=box, style=rounded];")
        
        # Add nodes with styling
        for node, attrs in self.graph.nodes(data=True):
            style = []
            label = node
            
            if attrs.get('node_type') == 'service':
                if attrs.get('exposed'):
                    style.append('color=red')
                    style.append('penwidth=2')
                    label = f"🔓 {node}"
                elif attrs.get('sensitivity') == 'high':
                    style.append('color=orange')
                    label = f"🔒 {node}"
                else:
                    style.append('color=green')
                
                if attrs.get('privileged'):
                    style.append('shape=diamond')
                    label = f"⚠️ {label}"
            
            elif attrs.get('node_type') == 'network':
                style.append('shape=ellipse')
                style.append('color=blue')
            
            elif attrs.get('node_type') == 'volume':
                style.append('shape=cylinder')
                style.append('color=gray')
            
            style_str = ', '.join(style) if style else ''
            lines.append(f'  "{node}" [label="{label}"{f", {style_str}" if style_str else ""}];')
        
        # Add edges
        for u, v, attrs in self.graph.edges(data=True):
            style = []
            
            if attrs.get('trust_boundary'):
                style.append('color=red')
                style.append('penwidth=2')
            
            if attrs.get('relation') == 'mounts':
                style.append('style=dashed')
            
            style_str = f' [{", ".join(style)}]' if style else ''
            lines.append(f'  "{u}" -> "{v}"{style_str};')
        
        lines.append("}")
        return '\n'.join(lines)
