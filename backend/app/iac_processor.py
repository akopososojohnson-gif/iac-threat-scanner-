from typing import Dict, List, Any, Optional, Union
import os

from .parser import IaCParser, ParsedIaC
from .terraform_parser import TerraformParser, ParsedTerraform
from .ansible_parser import AnsibleParser, ParsedAnsible


class IaCProcessor:
    
    def __init__(self):
        self.docker_parser = IaCParser()
        self.terraform_parser = TerraformParser()
        self.ansible_parser = AnsibleParser()
    
    def detect_file_type(self, content: str, filename: str) -> str:
        filename_lower = filename.lower()
        
        if filename_lower.endswith('.tf') or filename_lower.endswith('.tf.json'):
            return 'terraform'
        
        if 'ansible' in filename_lower or filename_lower.endswith('.yml') or filename_lower.endswith('.yaml'):
            if self._looks_like_ansible(content):
                return 'ansible'
        
        try:
            import yaml
            data = yaml.safe_load(content)
            
            if isinstance(data, dict):
                if 'services' in data:
                    return 'docker-compose'
                if 'apiVersion' in data and 'kind' in data:
                    return 'kubernetes'
                if 'provider' in data or 'resource' in data:
                    return 'terraform'
                if 'tasks' in data or 'plays' in data:
                    return 'ansible'
            
            elif isinstance(data, list):
                if len(data) > 0 and isinstance(data[0], dict):
                    if 'apiVersion' in data[0] and 'kind' in data[0]:
                        return 'kubernetes'
                    if 'tasks' in data[0] or 'hosts' in data[0]:
                        return 'ansible'
        
        except Exception:
            pass
        
        if filename_lower.endswith(('.yml', '.yaml')):
            return 'docker-compose'
        
        return 'unknown'
    
    def _looks_like_ansible(self, content: str) -> bool:
        ansible_indicators = [
            'hosts:',
            'tasks:',
            'become:',
            'ansible_',
            '- name:',
            'register:',
            'loop:',
            'with_items:',
        ]
        
        content_lower = content.lower()
        score = sum(1 for indicator in ansible_indicators if indicator in content_lower)
        
        return score >= 2
    
    def process(self, content: str, filename: str) -> Dict[str, Any]:
        file_type = self.detect_file_type(content, filename)
        
        result = {
            'file_type': file_type,
            'filename': filename,
            'parsed_data': None,
            'findings': [],
            'metadata': {
                'parser_used': None,
                'services_count': 0,
                'resources_count': 0,
            }
        }
        
        if file_type == 'docker-compose' or file_type == 'kubernetes':
            parsed = self.docker_parser.parse(content)
            result['parsed_data'] = parsed
            result['metadata']['parser_used'] = 'IaCParser'
            result['metadata']['services_count'] = len(parsed.services)
            
        elif file_type == 'terraform':
            parsed = self.terraform_parser.parse(content, filename)
            result['parsed_data'] = parsed
            result['metadata']['parser_used'] = 'TerraformParser'
            result['metadata']['resources_count'] = len(parsed.resources)
            
            result['findings'] = self.terraform_parser.analyze_security(parsed)
            
        elif file_type == 'ansible':
            parsed = self.ansible_parser.parse(content, filename)
            result['parsed_data'] = parsed
            result['metadata']['parser_used'] = 'AnsibleParser'
            result['metadata']['plays_count'] = len(parsed.plays)
            
            result['findings'] = self.ansible_parser.analyze_security(parsed)
            
        else:
            result['error'] = f"Unknown file type for: {filename}"
        
        return result
    
    def get_supported_extensions(self) -> List[str]:
        return ['.yml', '.yaml', '.tf', '.tf.json']
    
    def get_supported_types(self) -> Dict[str, str]:
        return {
            'docker-compose': 'Docker Compose configuration files',
            'kubernetes': 'Kubernetes manifest files',
            'terraform': 'Terraform configuration files (.tf, .tf.json)',
            'ansible': 'Ansible playbooks and roles',
        }
