from typing import List, Dict, Any
from pydantic import BaseModel


class RuleFinding(BaseModel):
    rule_id: str
    category: str
    title: str
    description: str
    service_name: str
    severity: str
    evidence: Dict[str, Any]
    remediation: str
    cwe_id: str


class RuleEngine:
    CWE_MAPPINGS = {
        'CWE-250': 'Execution with Unnecessary Privileges',
        'CWE-260': 'Password in Configuration File',
        'CWE-311': 'Missing Encryption of Sensitive Data',
        'CWE-319': 'Cleartext Transmission of Sensitive Information',
        'CWE-326': 'Inadequate Encryption Strength',
        'CWE-502': 'Deserialization of Untrusted Data',
        'CWE-798': 'Use of Hard-coded Credentials',
        'CWE-829': 'Inclusion of Functionality from Untrusted Control Sphere',
        'CWE-1104': 'Use of Unmaintained Third Party Components',
    }
    
    def __init__(self):
        self.findings: List[RuleFinding] = []
    
    def analyze(self, graph, parsed) -> List[RuleFinding]:
        self.findings = []
        
        self._check_privileged_mode(graph)
        self._check_root_user(graph)
        self._check_capabilities(graph)
        
        self._check_exposed_databases(graph)
        self._check_sensitive_file_mounts(graph)
        self._check_debug_mode(parsed)
        self._check_source_code_mounts(graph)
        
        self._check_hardcoded_passwords(parsed)
        
        self._check_missing_resource_limits(parsed)
        self._check_management_interfaces(graph)
        
        self._check_latest_tags(graph)
        self._check_deprecated_images(graph)
        self._check_untrusted_registries(graph)
        
        self._check_missing_network_policies(graph, parsed)
        self._check_exposed_docker_socket(graph)
        
        return self.findings
    
    def _add_finding(self, **kwargs):
        self.findings.append(RuleFinding(**kwargs))
    
    def _check_privileged_mode(self, graph):
        for node, attrs in graph.graph.nodes(data=True):
            if attrs.get('node_type') == 'service' and attrs.get('privileged'):
                self._add_finding(
                    rule_id='RULE-001',
                    category='privilege_escalation',
                    title='Container Running in Privileged Mode',
                    description=f'Service "{node}" is running with privileged: true, which grants full host access',
                    service_name=node,
                    severity='CRITICAL',
                    evidence={'privileged': True, 'image': attrs.get('image')},
                    remediation='Remove "privileged: true" and use "cap_add" for specific capabilities only',
                    cwe_id='CWE-250'
                )
    
    def _check_root_user(self, graph):
        for node, attrs in graph.graph.nodes(data=True):
            if attrs.get('node_type') != 'service':
                continue
            
            user = attrs.get('user', 'root')
            if user in ['root', '0', None, '']:
                self._add_finding(
                    rule_id='RULE-002',
                    category='privilege_escalation',
                    title='Container Running as Root User',
                    description=f'Service "{node}" does not specify a non-root user',
                    service_name=node,
                    severity='HIGH',
                    evidence={'user': user, 'image': attrs.get('image')},
                    remediation='Add "user: <non-root-uid>" to the service configuration',
                    cwe_id='CWE-250'
                )
    
    def _check_capabilities(self, graph):
        dangerous_caps = ['ALL', 'SYS_ADMIN', 'NET_ADMIN', 'SYS_PTRACE', 'SYS_MODULE']
        
        for node, attrs in graph.graph.nodes(data=True):
            if attrs.get('node_type') != 'service':
                continue
            
            cap_add = attrs.get('cap_add', [])
            for cap in cap_add:
                if cap.upper() in dangerous_caps:
                    self._add_finding(
                        rule_id='RULE-003',
                        category='privilege_escalation',
                        title=f'Dangerous Capability Added: {cap}',
                        description=f'Service "{node}" has capability "{cap}" which can lead to container escape',
                        service_name=node,
                        severity='HIGH',
                        evidence={'cap_add': cap_add},
                        remediation=f'Remove "{cap}" from cap_add unless absolutely necessary',
                        cwe_id='CWE-250'
                    )
    
    def _check_exposed_databases(self, graph):
        sensitive_ports = {
            3306: 'MySQL',
            5432: 'PostgreSQL',
            27017: 'MongoDB',
            6379: 'Redis',
            9200: 'Elasticsearch',
            5433: 'PostgreSQL (alt)',
            1433: 'MSSQL',
            1521: 'Oracle',
            9042: 'Cassandra',
            5984: 'CouchDB'
        }
        
        for node, attrs in graph.graph.nodes(data=True):
            if attrs.get('node_type') != 'service':
                continue
            
            ports = attrs.get('ports', [])
            for port_mapping in ports:
                if ':' in port_mapping:
                    host_port = port_mapping.split(':')[0].split('/')[0]
                    try:
                        host_port = int(host_port)
                        if host_port in sensitive_ports:
                            self._add_finding(
                                rule_id='RULE-004',
                                category='information_disclosure',
                                title=f'{sensitive_ports[host_port]} Database Exposed to Host',
                                description=f'Service "{node}" exposes {sensitive_ports[host_port]} port {host_port} to the host network',
                                service_name=node,
                                severity='CRITICAL',
                                evidence={'port_mapping': port_mapping, 'image': attrs.get('image')},
                                remediation='Remove port binding or restrict to localhost (127.0.0.1:port:port)',
                                cwe_id='CWE-319'
                            )
                    except ValueError:
                        continue
    
    def _check_sensitive_file_mounts(self, graph):
        sensitive_paths = [
            '/etc/shadow', '/etc/passwd', '/etc/hosts',
            '/var/run/docker.sock', '/root', '/home',
            '.env', '.git', '.ssh', '.aws', '.kube'
        ]
        
        for node, attrs in graph.graph.nodes(data=True):
            if attrs.get('node_type') != 'service':
                continue
            
            service = None
            for name, svc in graph.parsed.services.items():
                if name == node:
                    service = svc
                    break
            
            if service:
                for volume in service.volumes:
                    for path in sensitive_paths:
                        if path in volume:
                            self._add_finding(
                                rule_id='RULE-005',
                                category='information_disclosure',
                                title='Sensitive Host Path Mounted',
                                description=f'Service "{node}" mounts sensitive path "{path}"',
                                service_name=node,
                                severity='HIGH',
                                evidence={'volume': volume},
                                remediation=f'Remove mount for "{path}" or use read-only (:ro) if necessary',
                                cwe_id='CWE-311'
                            )
    
    def _check_debug_mode(self, parsed):
        debug_vars = ['DEBUG', 'NODE_ENV', 'ENVIRONMENT', 'RAILS_ENV', 'FLASK_ENV']
        
        for name, service in parsed.services.items():
            for env_var in debug_vars:
                if env_var in service.environment:
                    value = service.environment[env_var].lower()
                    if value in ['1', 'true', 'yes', 'development', 'dev', 'debug']:
                        self._add_finding(
                            rule_id='RULE-006',
                            category='information_disclosure',
                            title='Debug Mode Enabled',
                            description=f'Service "{name}" has {env_var}={value} which may expose sensitive information',
                            service_name=name,
                            severity='MEDIUM',
                            evidence={'env_var': env_var, 'value': value},
                            remediation=f'Set {env_var}=production for production deployments',
                            cwe_id='CWE-489'
                        )
    
    def _check_source_code_mounts(self, graph):
        for node, attrs in graph.graph.nodes(data=True):
            if attrs.get('node_type') != 'service':
                continue
            
            service = None
            for name, svc in graph.parsed.services.items():
                if name == node:
                    service = svc
                    break
            
            if service:
                for volume in service.volumes:
                    if volume.startswith('.:') or volume.startswith('./:'):
                        self._add_finding(
                            rule_id='RULE-007',
                            category='information_disclosure',
                            title='Source Code Directory Mounted',
                            description=f'Service "{node}" mounts current directory (.) which may expose source code',
                            service_name=node,
                            severity='LOW',
                            evidence={'volume': volume},
                            remediation='Use a specific subdirectory or remove the bind mount in production',
                            cwe_id='CWE-538'
                        )
    
    def _check_hardcoded_passwords(self, parsed):
        password_patterns = ['PASSWORD', 'PASSWD', 'PWD', 'SECRET', 'KEY', 'TOKEN']
        
        for name, service in parsed.services.items():
            for key, value in service.environment.items():
                key_upper = key.upper()
                for pattern in password_patterns:
                    if pattern in key_upper:
                        if not value.startswith('${') and not value.startswith('$'):
                            if len(value) > 0 and value.lower() not in ['changeme', 'password', 'secret', 'admin']:
                                self._add_finding(
                                    rule_id='RULE-008',
                                    category='credential_exposure',
                                    title='Hardcoded Credential in Environment',
                                    description=f'Service "{name}" has hardcoded value for {key}',
                                    service_name=name,
                                    severity='CRITICAL',
                                    evidence={'env_var': key, 'value_preview': value[:10] + '...'},
                                    remediation=f'Use Docker secrets or environment file with {key}_FILE',
                                    cwe_id='CWE-798'
                                )
    
    def _check_missing_resource_limits(self, parsed):
        for name, service in parsed.services.items():
            raw = service.raw_config
            deploy = raw.get('deploy', {})
            resources = deploy.get('resources', {})
            
            if not resources or not resources.get('limits'):
                self._add_finding(
                    rule_id='RULE-009',
                    category='denial_of_service',
                    title='No Resource Limits Defined',
                    description=f'Service "{name}" has no CPU/memory limits, allowing resource exhaustion',
                    service_name=name,
                    severity='MEDIUM',
                    evidence={'deploy': deploy},
                    remediation='Add deploy.resources.limits (cpu, memory) to the service',
                    cwe_id='CWE-770'
                )
    
    def _check_management_interfaces(self, graph):
        mgmt_ports = [22, 2222, 8080, 8443, 9000, 9090]
        
        for node, attrs in graph.graph.nodes(data=True):
            if attrs.get('node_type') != 'service':
                continue
            
            ports = attrs.get('ports', [])
            for port_mapping in ports:
                try:
                    host_port = int(port_mapping.split(':')[0].split('/')[0])
                    if host_port in mgmt_ports:
                        self._add_finding(
                            rule_id='RULE-010',
                            category='denial_of_service',
                            title=f'Management Interface Exposed (Port {host_port})',
                            description=f'Service "{node}" exposes management port {host_port}',
                            service_name=node,
                            severity='MEDIUM',
                            evidence={'port': host_port},
                            remediation='Restrict management interfaces to internal network or VPN only',
                            cwe_id='CWE-419'
                        )
                except (ValueError, IndexError):
                    continue
    
    def _check_latest_tags(self, graph):
        for node, attrs in graph.graph.nodes(data=True):
            if attrs.get('node_type') != 'service':
                continue
            
            image = attrs.get('image', '')
            if image and (':latest' in image or ':' not in image):
                self._add_finding(
                    rule_id='RULE-011',
                    category='supply_chain',
                    title='Non-deterministic Image Tag (latest)',
                    description=f'Service "{node}" uses image "{image}" without specific version tag',
                    service_name=node,
                    severity='MEDIUM',
                    evidence={'image': image},
                    remediation='Use specific version tag (e.g., node:18.17.0 instead of node:latest)',
                    cwe_id='CWE-1104'
                )
    
    def _check_deprecated_images(self, graph):
        deprecated = {
            'node:12': 'Node.js 12 is EOL',
            'node:14': 'Node.js 14 is EOL',
            'node:15': 'Node.js 15 is EOL',
            'python:2.7': 'Python 2.7 is EOL',
            'python:3.5': 'Python 3.5 is EOL',
            'python:3.6': 'Python 3.6 is EOL',
            'ruby:2.5': 'Ruby 2.5 is EOL',
            'ruby:2.6': 'Ruby 2.6 is EOL',
            'openjdk:8': 'OpenJDK 8 is outdated',
            'openjdk:11': 'Consider using newer LTS',
        }
        
        for node, attrs in graph.graph.nodes(data=True):
            if attrs.get('node_type') != 'service':
                continue
            
            image = attrs.get('image', '')
            for dep_image, message in deprecated.items():
                if dep_image in image:
                    self._add_finding(
                        rule_id='RULE-012',
                        category='supply_chain',
                        title='Deprecated Base Image',
                        description=f'Service "{node}": {message}',
                        service_name=node,
                        severity='MEDIUM',
                        evidence={'image': image},
                        remediation=f'Upgrade to a supported version of the base image',
                        cwe_id='CWE-1104'
                    )
    
    def _check_untrusted_registries(self, graph):
        trusted_registries = ['docker.io/library/', 'ghcr.io/', 'gcr.io/', 'amazonaws.com/']
        
        for node, attrs in graph.graph.nodes(data=True):
            if attrs.get('node_type') != 'service':
                continue
            
            image = attrs.get('image', '')
            if image and '/' in image:
                is_trusted = any(trusted in image for trusted in trusted_registries)
                if not is_trusted and '.' in image.split('/')[0]:
                    self._add_finding(
                        rule_id='RULE-013',
                        category='supply_chain',
                        title='Image from Custom Registry',
                        description=f'Service "{node}" uses image from non-standard registry',
                        service_name=node,
                        severity='LOW',
                        evidence={'image': image},
                        remediation='Verify the registry is trusted and images are signed',
                        cwe_id='CWE-829'
                    )
    
    def _check_missing_network_policies(self, graph, parsed):
        if len(parsed.services) > 3 and len(parsed.networks) == 0:
            self._add_finding(
                rule_id='RULE-014',
                category='information_disclosure',
                title='No Network Segmentation',
                description='Multiple services share the default network without segmentation',
                service_name='global',
                severity='LOW',
                evidence={'services': len(parsed.services), 'networks': len(parsed.networks)},
                remediation='Define custom networks to segment service communication',
                cwe_id='CWE-284'
            )
    
    def _check_exposed_docker_socket(self, graph):
        for node, attrs in graph.graph.nodes(data=True):
            if attrs.get('node_type') != 'service':
                continue
            
            service = None
            for name, svc in graph.parsed.services.items():
                if name == node:
                    service = svc
                    break
            
            if service:
                for volume in service.volumes:
                    if 'docker.sock' in volume or '/var/run/docker' in volume:
                        self._add_finding(
                            rule_id='RULE-015',
                            category='privilege_escalation',
                            title='Docker Socket Mounted',
                            description=f'Service "{node}" mounts Docker socket, allowing container escape',
                            service_name=node,
                            severity='CRITICAL',
                            evidence={'volume': volume},
                            remediation='Remove Docker socket mount or use Docker API proxy with limited permissions',
                            cwe_id='CWE-250'
                        )
