"""
Algorithm 4: Pattern Matcher for Secret Detection
Detects hardcoded credentials using regex patterns
"""
import re
from typing import List, Dict, Any, Tuple


class SecretDetector:
    """
    Detects hardcoded secrets in IaC files using regex patterns
    """
    
    # Regex patterns for different secret types
    PATTERNS = {
        'password': [
            r'(?i)(password|passwd|pwd)\s*[=:]\s*["\'][^"\']+["\']',
            r'(?i)(db_pass|database_password|admin_pass|root_password)\s*[=:]\s*\S+',
            r'(?i)(mysql_password|postgres_password|redis_password)\s*[=:]\s*["\'][^"\']+["\']',
        ],
        'api_key': [
            r'(?i)(api[_-]?key|apikey)\s*[=:]\s*["\'][a-zA-Z0-9]{16,}["\']',
            r'(?i)(aws_access_key_id|aws_secret_access_key)\s*[=:]\s*["\']?[A-Z0-9]{20}["\']?',
            r'(?i)(secret[_-]?key|client[_-]?secret)\s*[=:]\s*["\'][a-zA-Z0-9]{20,}["\']',
        ],
        'private_key': [
            r'-----BEGIN (RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----',
            r'-----BEGIN PRIVATE KEY-----',
            r'[A-Za-z0-9+/]{40,}={0,2}',  # Base64 blocks (potential keys)
        ],
        'token': [
            r'(?i)(bearer\s+[a-zA-Z0-9\-\._]+)',
            r'(?i)(token|access_token|auth_token|jwt)\s*[=:]\s*["\'][^"\']{8,}["\']',
            r'(?i)(github_token|gitlab_token|docker_token)\s*[=:]\s*["\'][^"\']+["\']',
        ],
        'connection_string': [
            r'(?i)(mongodb|mysql|postgres|redis|amqp)://[^:]+:[^@]+@',
            r'(?i)(database_url|connection_string|db_url)\s*[=:]\s*["\'][^"\']+["\']',
        ],
        'env_file': [
            r'\.env\s*[=:]\s*["\'][^"\']*\.env["\']',
            r'env_file:\s*-\s*\.env',
        ]
    }
    
    # Placeholders that are not real secrets
    FALSE_POSITIVES = [
        '${',  # Environment variable interpolation
        '$',
        '<',
        'changeme',
        'password',
        'secret',
        'example',
        'placeholder',
        'your_',
        'my_',
        'xxx',
        '***',
        'TODO',
        'FIXME',
    ]
    
    # File patterns that might contain secrets
    SENSITIVE_FILE_PATTERNS = [
        r'\.env',
        r'\.pem',
        r'\.key',
        r'credentials',
        r'secret',
        r'password',
    ]
    
    def __init__(self):
        self.compiled_patterns = {}
        for secret_type, patterns in self.PATTERNS.items():
            self.compiled_patterns[secret_type] = [
                re.compile(p) for p in patterns
            ]
    
    def scan(self, content: str) -> List[Dict[str, Any]]:
        """
        Scan content for secrets
        Returns list of findings with type, match, line number, etc.
        """
        findings = []
        lines = content.split('\n')
        
        for line_num, line in enumerate(lines, 1):
            for secret_type, patterns in self.compiled_patterns.items():
                for pattern in patterns:
                    for match in pattern.finditer(line):
                        matched_text = match.group(0)
                        
                        # Skip false positives
                        if self._is_false_positive(matched_text):
                            continue
                        
                        # Calculate entropy to filter random strings
                        if self._is_high_entropy(matched_text):
                            findings.append({
                                'type': secret_type,
                                'match': self._mask_secret(matched_text),
                                'raw_match': matched_text[:50],  # Truncated for display
                                'line_number': line_num,
                                'line_content': line.strip(),
                                'confidence': 'high' if secret_type in ['private_key', 'connection_string'] else 'medium',
                                'severity': 'CRITICAL' if secret_type == 'private_key' else 'HIGH'
                            })
        
        return findings
    
    def _is_false_positive(self, text: str) -> bool:
        """
        Check if match is a false positive
        """
        text_lower = text.lower()
        
        # Check for environment variable references
        if '${' in text or (text.startswith('$') and not text.startswith('$2')):
            return True
        
        # Check for placeholders
        for fp in self.FALSE_POSITIVES:
            if fp.lower() in text_lower:
                return True
        
        # Check if it's just a variable name without value
        if text.count('=') == 0 and text.count(':') == 0:
            return True
        
        return False
    
    def _is_high_entropy(self, text: str, threshold: float = 3.5) -> bool:
        """
        Calculate Shannon entropy to detect random strings (likely secrets)
        Returns True if entropy is above threshold
        """
        import math
        
        # Extract the actual value part
        value = text
        if '=' in text:
            value = text.split('=', 1)[1]
        elif ':' in text:
            value = text.split(':', 1)[1]
        
        # Remove quotes
        value = value.strip('"\' ')
        
        # Skip short values
        if len(value) < 8:
            return False
        
        # Calculate entropy
        entropy = 0
        for x in range(256):
            p_x = float(value.count(chr(x))) / len(value)
            if p_x > 0:
                entropy += - p_x * math.log(p_x, 2)
        
        return entropy > threshold
    
    def _mask_secret(self, text: str) -> str:
        """
        Mask the secret value for safe display
        """
        # Try to extract just the value part
        if '=' in text:
            parts = text.split('=', 1)
            key = parts[0]
            value = parts[1].strip('"\' ')
            masked_value = value[:2] + '*' * (len(value) - 4) + value[-2:] if len(value) > 4 else '****'
            return f"{key}={masked_value}"
        
        if ':' in text and '://' not in text:
            parts = text.split(':', 1)
            key = parts[0]
            value = parts[1].strip('"\' ')
            masked_value = value[:2] + '*' * (len(value) - 4) + value[-2:] if len(value) > 4 else '****'
            return f"{key}: {masked_value}"
        
        # For connection strings and other formats
        return text[:10] + '****' + text[-5:] if len(text) > 15 else '****'
    
    def check_sensitive_files(self, volumes: List[str]) -> List[Dict[str, Any]]:
        """
        Check if sensitive files are being mounted
        """
        findings = []
        
        for volume in volumes:
            for pattern in self.SENSITIVE_FILE_PATTERNS:
                if re.search(pattern, volume, re.IGNORECASE):
                    findings.append({
                        'type': 'sensitive_file_mount',
                        'match': volume,
                        'description': f'Potentially sensitive file/directory mounted: {volume}',
                        'severity': 'MEDIUM'
                    })
        
        return findings
