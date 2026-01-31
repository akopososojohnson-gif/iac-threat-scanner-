"""
Algorithm 1: YAML Parser & Graph Constructor
Parses Docker Compose, Kubernetes, Terraform, and Ansible files
"""
import yaml
import re
from typing import Dict, List, Any, Optional, Tuple, Union
from pydantic import BaseModel


class ServiceConfig(BaseModel):
    """Represents a service in docker-compose"""
    name: str
    image: Optional[str] = None
    build: Optional[Any] = None
    ports: List[str] = []
    environment: Dict[str, str] = {}
    volumes: List[str] = []
    networks: List[str] = []
    privileged: bool = False
    user: str = "root"
    command: Optional[str] = None
    entrypoint: Optional[str] = None
    restart: Optional[str] = None
    depends_on: List[str] = []
    cap_add: List[str] = []
    cap_drop: List[str] = []
    security_opt: List[str] = []
    raw_config: Dict[str, Any] = {}


class NetworkConfig(BaseModel):
    """Represents a network in docker-compose"""
    name: str
    driver: str = "bridge"
    external: bool = False
    internal: bool = False
    raw_config: Dict[str, Any] = {}


class VolumeConfig(BaseModel):
    """Represents a volume in docker-compose"""
    name: str
    driver: str = "local"
    external: bool = False
    raw_config: Dict[str, Any] = {}


class ParsedIaC(BaseModel):
    """Complete parsed IaC configuration"""
    file_type: str  # "docker-compose" or "kubernetes"
    version: Optional[str] = None
    services: Dict[str, ServiceConfig] = {}
    networks: Dict[str, NetworkConfig] = {}
    volumes: Dict[str, VolumeConfig] = {}
    raw_content: str = ""
    line_numbers: Dict[str, int] = {}  # Track line numbers for error reporting


class IaCParser:
    """
    Parses IaC files into structured data
    Supports Docker Compose and Kubernetes YAML
    """
    
    # Sensitive keywords for data classification
    SENSITIVE_KEYWORDS = [
        'password', 'passwd', 'pwd', 'secret', 'key', 'token',
        'api_key', 'apikey', 'auth', 'credential', 'private',
        'database', 'db', 'postgres', 'mysql', 'mongo', 'redis',
        'payment', 'credit', 'card', 'ssn', 'pii'
    ]
    
    # Ports that indicate sensitive services
    SENSITIVE_PORTS = {
        3306: 'mysql',
        5432: 'postgres',
        27017: 'mongodb',
        6379: 'redis',
        9200: 'elasticsearch',
        5433: 'postgres-alt',
        1433: 'mssql',
        1521: 'oracle'
    }
    
    def parse(self, content: str) -> ParsedIaC:
        """
        Main parsing entry point
        """
        try:
            data = yaml.safe_load(content)
        except yaml.YAMLError as e:
            raise ValueError(f"Invalid YAML: {e}")
        
        if not data:
            raise ValueError("Empty YAML file")
        
        # Handle list of documents (multi-document YAML)
        if isinstance(data, list):
            # Try to find a Docker Compose or Kubernetes document
            for doc in data:
                if isinstance(doc, dict):
                    file_type = self._detect_file_type(doc)
                    if file_type == "docker-compose":
                        return self._parse_docker_compose(doc, content)
                    elif file_type == "kubernetes":
                        return self._parse_kubernetes(doc, content)
            # If no valid document found, use the first one
            if len(data) > 0 and isinstance(data[0], dict):
                # Default to docker-compose if it has any content
                return self._parse_docker_compose(data[0], content)
            raise ValueError("No valid configuration found in YAML list")
        
        # Detect file type for single document
        file_type = self._detect_file_type(data)
        
        if file_type == "docker-compose":
            return self._parse_docker_compose(data, content)
        elif file_type == "kubernetes":
            return self._parse_kubernetes(data, content)
        else:
            # Try to parse as docker-compose anyway (lenient parsing)
            if isinstance(data, dict):
                return self._parse_docker_compose(data, content)
            raise ValueError("Unknown file type. Expected Docker Compose or Kubernetes YAML.")
    
    def _detect_file_type(self, data) -> str:
        """
        Detect if this is Docker Compose or Kubernetes
        """
        # Handle None or non-dict data
        if not isinstance(data, dict):
            if isinstance(data, list) and len(data) > 0:
                if isinstance(data[0], dict) and 'apiVersion' in data[0]:
                    return "kubernetes"
            return "unknown"
        
        # Check for Docker Compose - 'services' is the key indicator
        if 'services' in data and isinstance(data['services'], dict):
            return "docker-compose"
        
        # Check for Kubernetes
        if 'apiVersion' in data and 'kind' in data:
            return "kubernetes"
        
        # If it has common Docker Compose fields but no 'services', 
        # it might be a partial compose file - treat as docker-compose
        if any(key in data for key in ['version', 'volumes', 'networks']):
            return "docker-compose"
        
        return "unknown"
    
    def _parse_docker_compose(self, data: Dict, raw_content: str) -> ParsedIaC:
        """
        Parse Docker Compose format
        """
        result = ParsedIaC(
            file_type="docker-compose",
            version=data.get('version'),
            raw_content=raw_content
        )
        
        # Parse services
        services = data.get('services', {})
        for name, config in services.items():
            if config is None:
                config = {}
            result.services[name] = self._parse_service(name, config)
        
        # Parse networks
        networks = data.get('networks', {})
        for name, config in networks.items():
            if config is None:
                config = {}
            result.networks[name] = self._parse_network(name, config)
        
        # Parse volumes
        volumes = data.get('volumes', {})
        for name, config in volumes.items():
            if config is None:
                config = {}
            result.volumes[name] = self._parse_volume(name, config)
        
        return result
    
    def _parse_service(self, name: str, config: Dict) -> ServiceConfig:
        """
        Extract service configuration
        """
        # Handle ports - can be list of strings or complex objects
        ports = []
        raw_ports = config.get('ports', [])
        for port in raw_ports:
            if isinstance(port, str):
                ports.append(port)
            elif isinstance(port, dict):
                # Long syntax: {"target": 80, "published": 8080}
                target = port.get('target', '')
                published = port.get('published', '')
                if published and target:
                    ports.append(f"{published}:{target}")
                else:
                    ports.append(str(target))
        
        # Handle environment - can be dict or list of "KEY=VALUE"
        environment = {}
        raw_env = config.get('environment', {})
        if isinstance(raw_env, dict):
            environment = raw_env
        elif isinstance(raw_env, list):
            for item in raw_env:
                if '=' in item:
                    key, value = item.split('=', 1)
                    environment[key] = value
                else:
                    environment[item] = ""
        
        # Handle volumes
        volumes = []
        raw_volumes = config.get('volumes', [])
        for vol in raw_volumes:
            if isinstance(vol, str):
                volumes.append(vol)
            elif isinstance(vol, dict):
                # Long syntax
                source = vol.get('source', '')
                target = vol.get('target', '')
                if source and target:
                    volumes.append(f"{source}:{target}")
        
        # Handle networks - can be list or dict
        networks = []
        raw_networks = config.get('networks', [])
        if isinstance(raw_networks, list):
            networks = raw_networks
        elif isinstance(raw_networks, dict):
            networks = list(raw_networks.keys())
        
        # Handle depends_on - can be list or dict
        depends_on = []
        raw_depends = config.get('depends_on', [])
        if isinstance(raw_depends, list):
            depends_on = raw_depends
        elif isinstance(raw_depends, dict):
            depends_on = list(raw_depends.keys())
        
        # Handle build vs image
        image = config.get('image')
        build = config.get('build')
        
        return ServiceConfig(
            name=name,
            image=image,
            build=build,
            ports=ports,
            environment=environment,
            volumes=volumes,
            networks=networks,
            privileged=config.get('privileged', False),
            user=config.get('user', 'root'),
            command=config.get('command'),
            entrypoint=config.get('entrypoint'),
            restart=config.get('restart'),
            depends_on=depends_on,
            cap_add=config.get('cap_add', []),
            cap_drop=config.get('cap_drop', []),
            security_opt=config.get('security_opt', []),
            raw_config=config
        )
    
    def _parse_network(self, name: str, config: Dict) -> NetworkConfig:
        """
        Extract network configuration
        """
        return NetworkConfig(
            name=name,
            driver=config.get('driver', 'bridge'),
            external=config.get('external', False),
            internal=config.get('internal', False),
            raw_config=config
        )
    
    def _parse_volume(self, name: str, config: Dict) -> VolumeConfig:
        """
        Extract volume configuration
        """
        return VolumeConfig(
            name=name,
            driver=config.get('driver', 'local'),
            external=config.get('external', False),
            raw_config=config
        )
    
    def _parse_kubernetes(self, data: Dict, raw_content: str) -> ParsedIaC:
        """
        Parse Kubernetes YAML (basic support)
        """
        result = ParsedIaC(
            file_type="kubernetes",
            raw_content=raw_content
        )
        
        # Handle multi-document YAML
        documents = data if isinstance(data, list) else [data]
        
        for doc in documents:
            if not doc:
                continue
                
            kind = doc.get('kind', '')
            
            if kind == 'Deployment':
                spec = doc.get('spec', {})
                template = spec.get('template', {})
                pod_spec = template.get('spec', {})
                containers = pod_spec.get('containers', [])
                
                for container in containers:
                    name = container.get('name', 'unknown')
                    result.services[name] = ServiceConfig(
                        name=name,
                        image=container.get('image'),
                        ports=[str(p.get('containerPort', '')) for p in container.get('ports', [])],
                        environment={e.get('name', ''): e.get('value', '') for e in container.get('env', [])},
                        volumes=[v.get('name', '') for v in container.get('volumeMounts', [])],
                        privileged=container.get('securityContext', {}).get('privileged', False),
                        user=container.get('securityContext', {}).get('runAsUser', 'root'),
                        raw_config=container
                    )
        
        return result
    
    def is_exposed_to_internet(self, service: ServiceConfig) -> bool:
        """
        Check if service has ports exposed to host (potentially internet)
        """
        for port_mapping in service.ports:
            # Format: "HOST:CONTAINER" or just "CONTAINER"
            if ':' in port_mapping:
                return True  # Bound to host port
        return False
    
    def get_exposed_ports(self, service: ServiceConfig) -> List[Tuple[int, int]]:
        """
        Get list of (host_port, container_port) tuples
        """
        ports = []
        for port_mapping in service.ports:
            try:
                if ':' in port_mapping:
                    parts = port_mapping.split(':')
                    if len(parts) >= 2:
                        host_port = int(parts[0])
                        container_port = int(parts[1].split('/')[0])  # Remove /tcp /udp
                        ports.append((host_port, container_port))
                else:
                    container_port = int(port_mapping.split('/')[0])
                    ports.append((0, container_port))  # No host binding
            except (ValueError, IndexError):
                continue
        return ports
    
    def has_sensitive_data(self, service: ServiceConfig) -> Tuple[bool, List[str]]:
        """
        Check if service handles sensitive data based on keywords
        Returns (has_sensitive, list_of_matches)
        """
        matches = []
        text_to_check = f"{service.name} {service.image or ''}"
        
        # Check environment variables
        for key in service.environment.keys():
            text_to_check += f" {key}"
        
        text_lower = text_to_check.lower()
        for keyword in self.SENSITIVE_KEYWORDS:
            if keyword in text_lower:
                matches.append(keyword)
        
        # Check exposed ports for sensitive services
        for host_port, container_port in self.get_exposed_ports(service):
            if container_port in self.SENSITIVE_PORTS:
                matches.append(self.SENSITIVE_PORTS[container_port])
        
        return len(matches) > 0, list(set(matches))
