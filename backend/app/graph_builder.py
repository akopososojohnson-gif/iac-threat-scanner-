import networkx as nx
from typing import Dict, List, Any, Optional
from .parser import ParsedIaC, ServiceConfig, NetworkConfig, VolumeConfig


class GraphBuilder:
    
    def __init__(self):
        self.graph = None
    
    def build(self, parsed: ParsedIaC) -> 'IaCGraph':
        self.graph = nx.DiGraph()
        
        for name, service in parsed.services.items():
            self._add_service_node(name, service)
        
        for name, network in parsed.networks.items():
            self._add_network_node(name, network)
        
        for name, volume in parsed.volumes.items():
            self._add_volume_node(name, volume)
        
        self._add_relationships(parsed)
        
        return IaCGraph(self.graph, parsed)
    
    def _add_service_node(self, name: str, service: ServiceConfig):
        exposure = "internal"
        if service.ports:
            for port in service.ports:
                if ':' in port:
                    exposure = "external"
                    break
        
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
        self.graph.add_node(
            name,
            node_type="network",
            driver=network.driver,
            external=network.external,
            internal=network.internal
        )
    
    def _add_volume_node(self, name: str, volume: VolumeConfig):
        self.graph.add_node(
            name,
            node_type="volume",
            driver=volume.driver,
            external=volume.external
        )
    
    def _add_relationships(self, parsed: ParsedIaC):
        for name, service in parsed.services.items():
            for net_name in service.networks:
                if net_name in parsed.networks or net_name in self.graph:
                    self.graph.add_edge(
                        name, net_name,
                        relation="connects_to",
                        trust_boundary=False
                    )
            
            for vol in service.volumes:
                vol_name = vol.split(':')[0]
                if vol_name in parsed.volumes or vol_name in self.graph:
                    self.graph.add_edge(
                        name, vol_name,
                        relation="mounts",
                        read_only=':ro' in vol
                    )
            
            for dep in service.depends_on:
                if dep in parsed.services:
                    self.graph.add_edge(
                        name, dep,
                        relation="depends_on"
                    )
        
        for node, attrs in self.graph.nodes(data=True):
            if attrs.get('node_type') == 'service' and attrs.get('exposed'):
                for target, target_attrs in self.graph.nodes(data=True):
                    if target_attrs.get('node_type') == 'service':
                        if target_attrs.get('sensitivity') in ['medium', 'high']:
                            if nx.has_path(self.graph, node, target):
                                path = nx.shortest_path(self.graph, node, target)
                                for i in range(len(path) - 1):
                                    if self.graph.has_edge(path[i], path[i+1]):
                                        self.graph[path[i]][path[i+1]]['trust_boundary'] = True


class IaCGraph:
    
    def __init__(self, graph: nx.DiGraph, parsed: ParsedIaC):
        self.graph = graph
        self.parsed = parsed
    
    def get_services(self) -> List[str]:
        return [
            n for n, attrs in self.graph.nodes(data=True)
            if attrs.get('node_type') == 'service'
        ]
    
    def get_exposed_services(self) -> List[str]:
        return [
            n for n, attrs in self.graph.nodes(data=True)
            if attrs.get('node_type') == 'service' and attrs.get('exposed')
        ]
    
    def get_privileged_services(self) -> List[str]:
        return [
            n for n, attrs in self.graph.nodes(data=True)
            if attrs.get('node_type') == 'service' and attrs.get('privileged')
        ]
    
    def get_root_services(self) -> List[str]:
        return [
            n for n, attrs in self.graph.nodes(data=True)
            if attrs.get('node_type') == 'service' 
            and attrs.get('user') in ['root', '0', None]
        ]
    
    def get_data_flow_paths(self) -> List[List[str]]:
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
        lines = ["digraph G {"]
        lines.append("  rankdir=TB;")
        lines.append("  node [shape=box, style=rounded];")
        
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
