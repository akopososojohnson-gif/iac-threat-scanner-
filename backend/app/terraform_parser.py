from typing import Dict, List, Any, Optional
import json
import re
from dataclasses import dataclass, field


@dataclass
class TerraformResource:
    resource_type: str
    name: str
    config: Dict[str, Any]
    provider: str


@dataclass
class TerraformModule:
    source: str
    version: Optional[str]
    config: Dict[str, Any]


@dataclass
class ParsedTerraform:
    resources: List[TerraformResource] = field(default_factory=list)
    modules: List[TerraformModule] = field(default_factory=list)
    variables: Dict[str, Any] = field(default_factory=dict)
    providers: List[Dict[str, Any]] = field(default_factory=list)
    raw_config: Dict[str, Any] = field(default_factory=dict)


class TerraformParser:
    SENSITIVE_RESOURCES = [
        'aws_security_group',
        'aws_iam_policy',
        'aws_iam_role',
        'aws_rds_instance',
        'aws_s3_bucket',
        'aws_instance',
        'azurerm_network_security_group',
        'azurerm_storage_account',
        'google_compute_firewall',
        'google_storage_bucket',
    ]
    
    def __init__(self):
        self.findings: List[Dict] = []
    
    def parse(self, content: str, filename: str = "main.tf") -> ParsedTerraform:
        parsed = ParsedTerraform()
        parsed.raw_config = {'filename': filename, 'content': content}
        
        if filename.endswith('.json') or content.strip().startswith('{'):
            try:
                data = json.loads(content)
                self._parse_json(data, parsed)
            except json.JSONDecodeError:
                self._parse_hcl(content, parsed)
        else:
            self._parse_hcl(content, parsed)
        
        return parsed
    
    def _parse_json(self, data: Dict, parsed: ParsedTerraform):
        if 'resource' in data:
            for resource_type, resources in data['resource'].items():
                for name, config in resources.items():
                    provider = self._detect_provider(resource_type)
                    parsed.resources.append(TerraformResource(
                        resource_type=resource_type,
                        name=name,
                        config=config,
                        provider=provider
                    ))
        
        if 'module' in data:
            for name, config in data['module'].items():
                parsed.modules.append(TerraformModule(
                    source=config.get('source', ''),
                    version=config.get('version'),
                    config=config
                ))
        
        if 'variable' in data:
            parsed.variables = data['variable']
        
        if 'provider' in data:
            parsed.providers = data['provider']
    
    def _parse_hcl(self, content: str, parsed: ParsedTerraform):
        resource_pattern = r'resource\s+"([^"]+)"\s+"([^"]+)"\s*\{([^}]+(?:\{[^}]*\}[^}]*)*)\}'
        for match in re.finditer(resource_pattern, content, re.DOTALL):
            resource_type = match.group(1)
            name = match.group(2)
            config_block = match.group(3)
            
            config = self._parse_hcl_block(config_block)
            provider = self._detect_provider(resource_type)
            
            parsed.resources.append(TerraformResource(
                resource_type=resource_type,
                name=name,
                config=config,
                provider=provider
            ))
        
        module_pattern = r'module\s+"([^"]+)"\s*\{([^}]+(?:\{[^}]*\}[^}]*)*)\}'
        for match in re.finditer(module_pattern, content, re.DOTALL):
            name = match.group(1)
            config_block = match.group(2)
            config = self._parse_hcl_block(config_block)
            
            parsed.modules.append(TerraformModule(
                source=config.get('source', ''),
                version=config.get('version'),
                config=config
            ))
    
    def _parse_hcl_block(self, block: str) -> Dict[str, Any]:
        config = {}
        
        kv_pattern = r'(\w+)\s*=\s*([^\n]+)'
        for match in re.finditer(kv_pattern, block):
            key = match.group(1)
            value = match.group(2).strip()
            
            if value.startswith('"') and value.endswith('"'):
                value = value[1:-1]
            elif value == 'true':
                value = True
            elif value == 'false':
                value = False
            elif value.isdigit():
                value = int(value)
            
            config[key] = value
        
        return config
    
    def _detect_provider(self, resource_type: str) -> str:
        if resource_type.startswith('aws_'):
            return 'aws'
        elif resource_type.startswith('azurerm_'):
            return 'azure'
        elif resource_type.startswith('google_'):
            return 'gcp'
        elif resource_type.startswith('kubernetes_'):
            return 'kubernetes'
        elif resource_type.startswith('docker_'):
            return 'docker'
        else:
            return 'unknown'
    
    def analyze_security(self, parsed: ParsedTerraform) -> List[Dict]:
        findings = []
        
        for resource in parsed.resources:
            if resource.resource_type in self.SENSITIVE_RESOURCES:
                findings.extend(self._analyze_sensitive_resource(resource))
        
        for module in parsed.modules:
            findings.extend(self._analyze_module(module))
        
        return findings
    
    def _analyze_sensitive_resource(self, resource: TerraformResource) -> List[Dict]:
        findings = []
        config = resource.config
        
        if resource.resource_type == 'aws_security_group':
            if 'ingress' in config:
                ingress = config['ingress']
                if isinstance(ingress, dict):
                    cidr = ingress.get('cidr_blocks', [])
                    if '0.0.0.0/0' in str(cidr):
                        findings.append({
                            'rule_id': 'TF-001',
                            'severity': 'CRITICAL',
                            'category': 'network_security',
                            'title': 'Overly Permissive Security Group',
                            'description': f'Security group {resource.name} allows traffic from 0.0.0.0/0',
                            'resource': resource.name,
                            'provider': resource.provider,
                            'remediation': 'Restrict CIDR blocks to specific IP ranges',
                            'cwe_id': 'CWE-284'
                        })
        
        elif resource.resource_type == 'aws_s3_bucket':
            if config.get('acl') == 'public-read':
                findings.append({
                    'rule_id': 'TF-002',
                    'severity': 'HIGH',
                    'category': 'information_disclosure',
                    'title': 'Public S3 Bucket',
                    'description': f'S3 bucket {resource.name} is publicly readable',
                    'resource': resource.name,
                    'provider': resource.provider,
                    'remediation': 'Set bucket ACL to private or use bucket policy',
                    'cwe_id': 'CWE-284'
                })
        
        elif resource.resource_type == 'aws_rds_instance':
            if config.get('publicly_accessible', False):
                findings.append({
                    'rule_id': 'TF-003',
                    'severity': 'CRITICAL',
                    'category': 'information_disclosure',
                    'title': 'Publicly Accessible RDS Instance',
                    'description': f'RDS instance {resource.name} is publicly accessible',
                    'resource': resource.name,
                    'provider': resource.provider,
                    'remediation': 'Set publicly_accessible = false',
                    'cwe_id': 'CWE-284'
                })
            
            if not config.get('storage_encrypted', False):
                findings.append({
                    'rule_id': 'TF-004',
                    'severity': 'HIGH',
                    'category': 'cryptographic_failure',
                    'title': 'Unencrypted RDS Storage',
                    'description': f'RDS instance {resource.name} does not have encrypted storage',
                    'resource': resource.name,
                    'provider': resource.provider,
                    'remediation': 'Set storage_encrypted = true',
                    'cwe_id': 'CWE-311'
                })
        
        elif resource.resource_type == 'aws_instance':
            if 'iam_instance_profile' not in config:
                findings.append({
                    'rule_id': 'TF-005',
                    'severity': 'MEDIUM',
                    'category': 'access_control',
                    'title': 'EC2 Instance Without IAM Role',
                    'description': f'EC2 instance {resource.name} has no IAM instance profile',
                    'resource': resource.name,
                    'provider': resource.provider,
                    'remediation': 'Attach an IAM instance profile with minimal permissions',
                    'cwe_id': 'CWE-250'
                })
        
        return findings
    
    def _analyze_module(self, module: TerraformModule) -> List[Dict]:
        findings = []
        
        if not module.version and '?' not in module.source and '://' not in module.source:
            findings.append({
                'rule_id': 'TF-006',
                'severity': 'MEDIUM',
                'category': 'supply_chain',
                'title': 'Unpinned Module Version',
                'description': f'Module {module.source} does not have a pinned version',
                'resource': module.source,
                'provider': 'terraform',
                'remediation': 'Specify a version constraint for the module',
                'cwe_id': 'CWE-1104'
            })
        
        if module.source.startswith('http://'):
            findings.append({
                'rule_id': 'TF-007',
                'severity': 'HIGH',
                'category': 'supply_chain',
                'title': 'Insecure Module Source',
                'description': f'Module uses HTTP instead of HTTPS: {module.source}',
                'resource': module.source,
                'provider': 'terraform',
                'remediation': 'Use HTTPS for module sources',
                'cwe_id': 'CWE-319'
            })
        
        return findings
