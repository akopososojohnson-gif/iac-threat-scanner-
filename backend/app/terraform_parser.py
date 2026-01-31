"""
Terraform Configuration Parser
Parses .tf and .tf.json files for security analysis
"""
from typing import Dict, List, Any, Optional
import json
import re
from dataclasses import dataclass, field


@dataclass
class TerraformResource:
    """Represents a Terraform resource"""
    resource_type: str  # aws_instance, aws_security_group, etc.
    name: str
    config: Dict[str, Any]
    provider: str  # aws, azure, gcp


@dataclass
class TerraformModule:
    """Represents a Terraform module"""
    source: str
    version: Optional[str]
    config: Dict[str, Any]


@dataclass
class ParsedTerraform:
    """Parsed Terraform configuration"""
    resources: List[TerraformResource] = field(default_factory=list)
    modules: List[TerraformModule] = field(default_factory=list)
    variables: Dict[str, Any] = field(default_factory=dict)
    providers: List[Dict[str, Any]] = field(default_factory=list)
    raw_config: Dict[str, Any] = field(default_factory=dict)


class TerraformParser:
    """
    Parser for Terraform configuration files
    Supports both HCL (.tf) and JSON (.tf.json) formats
    """
    
    # High-risk resource types that need extra scrutiny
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
        """
        Parse Terraform configuration
        
        Args:
            content: The Terraform file content
            filename: Name of the file (to determine format)
            
        Returns:
            ParsedTerraform object with extracted resources
        """
        parsed = ParsedTerraform()
        parsed.raw_config = {'filename': filename, 'content': content}
        
        # Check if JSON format
        if filename.endswith('.json') or content.strip().startswith('{'):
            try:
                data = json.loads(content)
                self._parse_json(data, parsed)
            except json.JSONDecodeError:
                # Try HCL parsing
                self._parse_hcl(content, parsed)
        else:
            # HCL format
            self._parse_hcl(content, parsed)
        
        return parsed
    
    def _parse_json(self, data: Dict, parsed: ParsedTerraform):
        """Parse JSON format Terraform"""
        # Parse resources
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
        
        # Parse modules
        if 'module' in data:
            for name, config in data['module'].items():
                parsed.modules.append(TerraformModule(
                    source=config.get('source', ''),
                    version=config.get('version'),
                    config=config
                ))
        
        # Parse variables
        if 'variable' in data:
            parsed.variables = data['variable']
        
        # Parse providers
        if 'provider' in data:
            parsed.providers = data['provider']
    
    def _parse_hcl(self, content: str, parsed: ParsedTerraform):
        """
        Parse HCL format Terraform (simplified parser)
        Note: For production, use python-hcl2 library
        """
        # Simple regex-based parsing for demonstration
        
        # Parse resources
        resource_pattern = r'resource\s+"([^"]+)"\s+"([^"]+)"\s*\{([^}]+(?:\{[^}]*\}[^}]*)*)\}'
        for match in re.finditer(resource_pattern, content, re.DOTALL):
            resource_type = match.group(1)
            name = match.group(2)
            config_block = match.group(3)
            
            # Parse config block into dict (simplified)
            config = self._parse_hcl_block(config_block)
            provider = self._detect_provider(resource_type)
            
            parsed.resources.append(TerraformResource(
                resource_type=resource_type,
                name=name,
                config=config,
                provider=provider
            ))
        
        # Parse modules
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
        """Parse HCL block content into dictionary"""
        config = {}
        
        # Simple key-value parsing
        kv_pattern = r'(\w+)\s*=\s*([^\n]+)'
        for match in re.finditer(kv_pattern, block):
            key = match.group(1)
            value = match.group(2).strip()
            
            # Clean up value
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
        """Detect cloud provider from resource type"""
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
        """
        Analyze parsed Terraform for security issues
        """
        findings = []
        
        for resource in parsed.resources:
            # Check for sensitive resources
            if resource.resource_type in self.SENSITIVE_RESOURCES:
                findings.extend(self._analyze_sensitive_resource(resource))
        
        # Check modules for security issues
        for module in parsed.modules:
            findings.extend(self._analyze_module(module))
        
        return findings
    
    def _analyze_sensitive_resource(self, resource: TerraformResource) -> List[Dict]:
        """Analyze a sensitive resource for security issues"""
        findings = []
        config = resource.config
        
        # AWS Security Group Analysis
        if resource.resource_type == 'aws_security_group':
            # Check for overly permissive ingress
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
        
        # AWS S3 Bucket Analysis
        elif resource.resource_type == 'aws_s3_bucket':
            # Check for public access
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
        
        # AWS RDS Analysis
        elif resource.resource_type == 'aws_rds_instance':
            # Check for public accessibility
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
            
            # Check for unencrypted storage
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
        
        # AWS EC2 Instance Analysis
        elif resource.resource_type == 'aws_instance':
            # Check for IAM profile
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
        """Analyze a module for security issues"""
        findings = []
        
        # Check for module version pinning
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
        
        # Check for external module sources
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
