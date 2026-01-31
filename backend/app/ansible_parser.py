"""
Ansible Playbook Parser
Parses .yml playbook files for security analysis
"""
from typing import Dict, List, Any, Optional
import yaml
from dataclasses import dataclass, field


@dataclass
class AnsibleTask:
    """Represents an Ansible task"""
    name: str
    module: str  # shell, command, copy, template, etc.
    args: Dict[str, Any]
    become: bool  # Run as root/sudo
    when_condition: Optional[str]
    task_id: int


@dataclass
class AnsiblePlay:
    """Represents a play in a playbook"""
    name: str
    hosts: str
    become: bool
    tasks: List[AnsibleTask] = field(default_factory=list)
    vars: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ParsedAnsible:
    """Parsed Ansible playbook"""
    plays: List[AnsiblePlay] = field(default_factory=list)
    raw_content: str = ""
    file_type: str = "playbook"  # playbook, role, inventory


class AnsibleParser:
    """
    Parser for Ansible playbooks, roles, and inventories
    """
    
    # High-risk modules that need extra scrutiny
    RISKY_MODULES = [
        'shell',
        'command',
        'raw',
        'script',
    ]
    
    # Modules that handle sensitive data
    SENSITIVE_MODULES = [
        'copy',
        'template',
        'lineinfile',
        'replace',
        'get_url',
        'uri',
    ]
    
    # Dangerous shell commands
    DANGEROUS_COMMANDS = [
        'rm -rf /',
        'mkfs.',
        'dd if=',
        '> /dev/sda',
        'chmod 777',
        'curl .*|.*sh',  # curl pipe to shell
        'wget .*|.*sh',  # wget pipe to shell
    ]
    
    def __init__(self):
        self.findings: List[Dict] = []
    
    def parse(self, content: str, filename: str = "playbook.yml") -> ParsedAnsible:
        """
        Parse Ansible playbook
        
        Args:
            content: The playbook YAML content
            filename: Name of the file
            
        Returns:
            ParsedAnsible object with extracted plays and tasks
        """
        parsed = ParsedAnsible()
        parsed.raw_content = content
        
        # Determine file type
        if 'roles/' in filename or '/tasks/' in filename:
            parsed.file_type = 'role'
        elif 'inventory' in filename or 'hosts' in filename:
            parsed.file_type = 'inventory'
        
        try:
            data = yaml.safe_load(content)
            
            if not data:
                return parsed
            
            # Handle both single play and list of plays
            if isinstance(data, dict):
                # Single play or role task file
                if 'tasks' in data or 'hosts' in data:
                    play = self._parse_play(data, 0)
                    parsed.plays.append(play)
                else:
                    # Role task file (list of tasks)
                    play = AnsiblePlay(
                        name="Role Tasks",
                        hosts="all",
                        become=False,
                        tasks=self._parse_tasks(data if isinstance(data, list) else [data])
                    )
                    parsed.plays.append(play)
            
            elif isinstance(data, list):
                # Multiple plays
                for i, play_data in enumerate(data):
                    if isinstance(play_data, dict):
                        play = self._parse_play(play_data, i)
                        parsed.plays.append(play)
        
        except yaml.YAMLError as e:
            print(f"Error parsing Ansible file: {e}")
        
        return parsed
    
    def _parse_play(self, data: Dict, play_id: int) -> AnsiblePlay:
        """Parse a single play"""
        play = AnsiblePlay(
            name=data.get('name', f'Play {play_id + 1}'),
            hosts=data.get('hosts', 'all'),
            become=data.get('become', False),
            vars=data.get('vars', {})
        )
        
        # Parse tasks
        if 'tasks' in data:
            play.tasks = self._parse_tasks(data['tasks'])
        
        # Parse pre_tasks and post_tasks
        if 'pre_tasks' in data:
            play.tasks.extend(self._parse_tasks(data['pre_tasks']))
        if 'post_tasks' in data:
            play.tasks.extend(self._parse_tasks(data['post_tasks']))
        
        # Parse handlers
        if 'handlers' in data:
            play.tasks.extend(self._parse_tasks(data['handlers']))
        
        return play
    
    def _parse_tasks(self, tasks_data: List[Dict]) -> List[AnsibleTask]:
        """Parse a list of tasks"""
        tasks = []
        
        for i, task_data in enumerate(tasks_data):
            if not isinstance(task_data, dict):
                continue
            
            # Skip empty tasks
            if not task_data:
                continue
            
            task_name = task_data.get('name', f'Task {i + 1}')
            task_become = task_data.get('become', False)
            when_condition = task_data.get('when')
            
            # Find the module being used
            module = None
            args = {}
            
            for key, value in task_data.items():
                if key not in ['name', 'become', 'when', 'with_items', 'loop', 'register', 'tags', 'ignore_errors', 'changed_when', 'failed_when', 'notify', 'delegate_to']:
                    module = key
                    args = value if isinstance(value, dict) else {'_raw': value}
                    break
            
            if module:
                tasks.append(AnsibleTask(
                    name=task_name,
                    module=module,
                    args=args,
                    become=task_become,
                    when_condition=str(when_condition) if when_condition else None,
                    task_id=i
                ))
        
        return tasks
    
    def analyze_security(self, parsed: ParsedAnsible) -> List[Dict]:
        """
        Analyze parsed Ansible for security issues
        """
        findings = []
        
        for play in parsed.plays:
            # Check for play-level issues
            if play.become:
                findings.append({
                    'rule_id': 'ANSIBLE-001',
                    'severity': 'MEDIUM',
                    'category': 'privilege_escalation',
                    'title': 'Play Runs with Elevated Privileges',
                    'description': f"Play '{play.name}' runs with become: yes at play level",
                    'resource': play.name,
                    'remediation': 'Use become only on specific tasks that need it',
                    'cwe_id': 'CWE-250'
                })
            
            # Analyze each task
            for task in play.tasks:
                findings.extend(self._analyze_task(task, play))
        
        return findings
    
    def _analyze_task(self, task: AnsibleTask, play: AnsiblePlay) -> List[Dict]:
        """Analyze a single task for security issues"""
        findings = []
        
        # Check for risky modules
        if task.module in self.RISKY_MODULES:
            findings.extend(self._analyze_risky_module(task, play))
        
        # Check for sensitive modules
        if task.module in self.SENSITIVE_MODULES:
            findings.extend(self._analyze_sensitive_module(task, play))
        
        # Check for hardcoded credentials
        findings.extend(self._check_hardcoded_secrets(task, play))
        
        # Check for become escalation
        if task.become and play.become:
            findings.append({
                'rule_id': 'ANSIBLE-002',
                'severity': 'LOW',
                'category': 'redundancy',
                'title': 'Redundant become Directive',
                'description': f"Task '{task.name}' has become: yes but play already has become",
                'resource': task.name,
                'remediation': 'Remove redundant become from task',
                'cwe_id': None
            })
        
        return findings
    
    def _analyze_risky_module(self, task: AnsibleTask, play: AnsiblePlay) -> List[Dict]:
        """Analyze shell/command/raw modules"""
        findings = []
        
        # Get the command being executed
        command = ""
        if isinstance(task.args, dict):
            if '_raw' in task.args:
                command = str(task.args['_raw'])
            elif 'cmd' in task.args:
                command = str(task.args['cmd'])
        else:
            command = str(task.args)
        
        # Check for dangerous commands
        for dangerous in self.DANGEROUS_COMMANDS:
            if dangerous in command.lower():
                findings.append({
                    'rule_id': 'ANSIBLE-003',
                    'severity': 'CRITICAL',
                    'category': 'command_injection',
                    'title': 'Potentially Dangerous Command',
                    'description': f"Task '{task.name}' uses potentially dangerous command: {command[:50]}...",
                    'resource': task.name,
                    'remediation': 'Review and validate the command. Use Ansible modules instead.',
                    'cwe_id': 'CWE-78'
                })
        
        # Check for curl | bash pattern
        if '|' in command and ('curl' in command or 'wget' in command):
            findings.append({
                'rule_id': 'ANSIBLE-004',
                'severity': 'HIGH',
                'category': 'supply_chain',
                'title': 'Remote Code Execution via Pipe',
                'description': f"Task '{task.name}' pipes curl/wget output to shell",
                'resource': task.name,
                'remediation': 'Download file first, verify checksum, then execute',
                'cwe_id': 'CWE-829'
            })
        
        # Check for unquoted variables (potential injection)
        if '{{' in command and '}}' in command:
            findings.append({
                'rule_id': 'ANSIBLE-005',
                'severity': 'MEDIUM',
                'category': 'command_injection',
                'title': 'Variable in Shell Command',
                'description': f"Task '{task.name}' uses variables in shell command",
                'resource': task.name,
                'remediation': 'Use Ansible modules instead of shell, or quote variables properly',
                'cwe_id': 'CWE-78'
            })
        
        return findings
    
    def _analyze_sensitive_module(self, task: AnsibleTask, play: AnsiblePlay) -> List[Dict]:
        """Analyze copy, template, get_url modules"""
        findings = []
        
        # Check for get_url without checksum
        if task.module == 'get_url':
            if 'checksum' not in task.args and 'sha256sum' not in task.args:
                findings.append({
                    'rule_id': 'ANSIBLE-006',
                    'severity': 'MEDIUM',
                    'category': 'supply_chain',
                    'title': 'Download Without Checksum Verification',
                    'description': f"Task '{task.name}' downloads file without checksum verification",
                    'resource': task.name,
                    'remediation': 'Add checksum or sha256sum parameter',
                    'cwe_id': 'CWE-494'
                })
            
            # Check for HTTP (not HTTPS)
            url = task.args.get('url', '')
            if url.startswith('http://'):
                findings.append({
                    'rule_id': 'ANSIBLE-007',
                    'severity': 'HIGH',
                    'category': 'cryptographic_failure',
                    'title': 'Insecure HTTP Download',
                    'description': f"Task '{task.name}' downloads over HTTP instead of HTTPS",
                    'resource': task.name,
                    'remediation': 'Use HTTPS URLs',
                    'cwe_id': 'CWE-319'
                })
        
        # Check for copy/template with sensitive permissions
        if task.module in ['copy', 'template']:
            mode = str(task.args.get('mode', ''))
            if mode in ['777', '666', '0777', '0666']:
                findings.append({
                    'rule_id': 'ANSIBLE-008',
                    'severity': 'HIGH',
                    'category': 'access_control',
                    'title': 'Overly Permissive File Permissions',
                    'description': f"Task '{task.name}' sets permissions to {mode}",
                    'resource': task.name,
                    'remediation': 'Use more restrictive permissions (644 or 600)',
                    'cwe_id': 'CWE-732'
                })
        
        return findings
    
    def _check_hardcoded_secrets(self, task: AnsibleTask, play: AnsiblePlay) -> List[Dict]:
        """Check for hardcoded passwords and secrets"""
        findings = []
        
        # Convert args to string for searching
        args_str = str(task.args)
        
        # Patterns for secrets
        secret_patterns = [
            (r'password\s*[=:]\s*["\'][^"\']+["\']', 'password'),
            (r'secret\s*[=:]\s*["\'][^"\']+["\']', 'secret'),
            (r'api_key\s*[=:]\s*["\'][^"\']+["\']', 'API key'),
            (r'token\s*[=:]\s*["\'][^"\']+["\']', 'token'),
            (r'aws_access_key_id\s*[=:]\s*["\'][^"\']+["\']', 'AWS access key'),
            (r'private_key\s*[=:]\s*["\'][^"\']+["\']', 'private key'),
        ]
        
        import re
        for pattern, secret_type in secret_patterns:
            if re.search(pattern, args_str, re.IGNORECASE):
                findings.append({
                    'rule_id': 'ANSIBLE-009',
                    'severity': 'CRITICAL',
                    'category': 'credential_exposure',
                    'title': f'Hardcoded {secret_type.title()} in Task',
                    'description': f"Task '{task.name}' appears to have hardcoded {secret_type}",
                    'resource': task.name,
                    'remediation': 'Use Ansible Vault or environment variables',
                    'cwe_id': 'CWE-798'
                })
        
        return findings
