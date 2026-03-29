"""Secret Scanner - Core detection logic."""

import os
import re
import json
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import List, Dict, Optional, Any


@dataclass
class SecretMatch:
    """Represents a detected secret."""
    file_path: str
    line_number: int
    secret_type: str
    matched_text: str
    context: str
    
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class SecretPattern:
    """Defines a pattern for detecting secrets."""
    
    def __init__(self, name: str, pattern: str, extensions: List[str], 
                 severity: str = "high", description: str = ""):
        self.name = name
        self.pattern = re.compile(pattern, re.IGNORECASE)
        self.extensions = extensions
        self.severity = severity
        self.description = description
    
    def matches(self, content: str) -> List[re.Match]:
        return list(self.pattern.finditer(content))


DEFAULT_PATTERNS = [
    SecretPattern(
        name="AWS Access Key",
        pattern=r'(?:aws_access_key_id|aws_secret_access_key|aws_access_key)\s*[=:]\s*["\']?([A-Z0-9]{20})["\']?',
        extensions=[".env", ".cfg", ".ini", ".json", ".yaml", ".yml", ".txt", ".sh"],
        severity="critical",
        description="AWS Access Key ID"
    ),
    SecretPattern(
        name="AWS Secret Key",
        pattern=r'(?:aws_secret_access_key|aws_secret_key)\s*[=:]\s*["\']?([A-Za-z0-9/+=]{40})["\']?',
        extensions=[".env", ".cfg", ".ini", ".json", ".yaml", ".yml", ".txt", ".sh"],
        severity="critical",
        description="AWS Secret Access Key"
    ),
    SecretPattern(
        name="GitHub Token",
        pattern=r'(?:gh_token|github_token|gho_[a-zA-Z0-9]{36}|ghp_[a-zA-Z0-9]{36})',
        extensions=[".env", ".json", ".yaml", ".yml", ".txt", ".sh", ".config"],
        severity="critical",
        description="GitHub Personal Access Token"
    ),
    SecretPattern(
        name="GitHub OAuth",
        pattern=r'gho_[a-zA-Z0-9]{36}',
        extensions=[".env", ".json", ".yaml", ".yml", ".txt"],
        severity="critical",
        description="GitHub OAuth Token"
    ),
    SecretPattern(
        name="Stripe API Key",
        pattern=r'(?:stripe_api_key|stripe_key|sk_live_[a-zA-Z0-9]{24}|sk_test_[a-zA-Z0-9]{24})',
        extensions=[".env", ".json", ".yaml", ".yml", ".txt", ".py"],
        severity="critical",
        description="Stripe API Key"
    ),
    SecretPattern(
        name="Stripe Live Key",
        pattern=r'sk_live_[a-zA-Z0-9]{24,}',
        extensions=[".env", ".json", ".yaml", ".yml", ".txt"],
        severity="critical",
        description="Stripe Live API Key"
    ),
    SecretPattern(
        name="JWT Token",
        pattern=r'eyJ[A-Za-z0-9-_]+\.eyJ[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+',
        extensions=[".env", ".json", ".yaml", ".yml", ".txt", ".js", ".ts"],
        severity="high",
        description="JSON Web Token"
    ),
    SecretPattern(
        name="Bearer Token",
        pattern=r'(?:bearer\s+token|authorization\s*[=:]\s*["\']?Bearer\s+[a-zA-Z0-9\-_.~+/]+=*)',
        extensions=[".env", ".json", ".yaml", ".yml", ".txt", ".js", ".ts"],
        severity="high",
        description="Bearer Token in Authorization header"
    ),
    SecretPattern(
        name="Password Assignment",
        pattern=r'(?:password|passwd|pwd)\s*[=:]\s*["\']?([a-zA-Z0-9!@#$%^&*()_+=-]{6,})["\']?',
        extensions=[".env", ".json", ".yaml", ".yml", ".txt", ".config", ".ini", ".py"],
        severity="high",
        description="Password in configuration"
    ),
    SecretPattern(
        name="Database Password",
        pattern=r'(?:db_password|database_password|mysql_password|postgres_password|mongodb_password|redis_password)\s*[=:]\s*["\']?([^\s"\']{4,})["\']?',
        extensions=[".env", ".yaml", ".yml", ".json", ".config", ".ini", ".txt"],
        severity="critical",
        description="Database password"
    ),
    SecretPattern(
        name="Private Key",
        pattern=r'-----BEGIN (?:RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----',
        extensions=[".pem", ".key", ".pub", ".txt", ".env"],
        severity="critical",
        description="Private key file"
    ),
    SecretPattern(
        name="Slack Token",
        pattern=r'xox[baprs]-[0-9]{10,}-[0-9]{10,}-[a-zA-Z0-9]{24,}',
        extensions=[".env", ".json", ".yaml", ".yml", ".txt"],
        severity="high",
        description="Slack API Token"
    ),
    SecretPattern(
        name="Slack Webhook",
        pattern=r'https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+',
        extensions=[".env", ".json", ".yaml", ".yml", ".txt"],
        severity="medium",
        description="Slack Webhook URL"
    ),
    SecretPattern(
        name="API Key Generic",
        pattern=r'(?:api[_-]?key|apikey)\s*[=:]\s*["\']?([a-zA-Z0-9]{16,})["\']?',
        extensions=[".env", ".json", ".yaml", ".yml", ".txt", ".config"],
        severity="high",
        description="Generic API Key"
    ),
    SecretPattern(
        name="Secret Key",
        pattern=r'(?:secret[_-]?key|secret_key)\s*[=:]\s*["\']?([a-zA-Z0-9!@#$%^&*]{8,})["\']?',
        extensions=[".env", ".json", ".yaml", ".yml", ".txt", ".config"],
        severity="high",
        description="Generic Secret Key"
    ),
    SecretPattern(
        name="Google API Key",
        pattern=r'AIza[0-9A-Za-z-_]{35}',
        extensions=[".env", ".json", ".yaml", ".yml", ".txt"],
        severity="high",
        description="Google API Key"
    ),
    SecretPattern(
        name="Firebase Key",
        pattern=r'AAAA[a-zA-Z0-9_-]{7}:[a-zA-Z0-9_-]{140}',
        extensions=[".env", ".json", ".yaml", ".yml", ".txt"],
        severity="high",
        description="Firebase Cloud Messaging Key"
    ),
    SecretPattern(
        name="Twilio API Key",
        pattern=r'SK[a-f0-9]{32}',
        extensions=[".env", ".json", ".yaml", ".yml", ".txt"],
        severity="high",
        description="Twilio API Key"
    ),
    SecretPattern(
        name="Mailchimp API Key",
        pattern=r'[a-f0-9]{32}-us[0-9]{1,2}',
        extensions=[".env", ".json", ".yaml", ".yml", ".txt"],
        severity="medium",
        description="Mailchimp API Key"
    ),
    SecretPattern(
        name="SendGrid API Key",
        pattern=r'SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}',
        extensions=[".env", ".json", ".yaml", ".yml", ".txt"],
        severity="critical",
        description="SendGrid API Key"
    ),
    SecretPattern(
        name="NPM Token",
        pattern=r'npm_[A-Za-z0-9]{36}',
        extensions=[".npmrc", ".env", ".txt"],
        severity="high",
        description="NPM Access Token"
    ),
    SecretPattern(
        name="Heroku API Key",
        pattern=r'[h|H][e|E][r|R][o|O][k|K][u|U].*[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}',
        extensions=[".env", ".json", ".txt"],
        severity="high",
        description="Heroku API Key"
    ),
    SecretPattern(
        name="Connection String",
        pattern=r'(?:mongodb|postgres|mysql|redis)://[^\s"\'<>]+',
        extensions=[".env", ".json", ".yaml", ".yml", ".txt", ".config"],
        severity="critical",
        description="Database connection string"
    ),
    SecretPattern(
        name="SSH Password",
        pattern=r'(?:ssh_password|ssh_pass)\s*[=:]\s*["\']?([^\s"\']{4,})["\']?',
        extensions=[".env", ".config", ".txt", ".sh"],
        severity="high",
        description="SSH Password"
    ),
    SecretPattern(
        name="Azure Key",
        pattern=r'[a-zA-Z0-9+/]{86}==',
        extensions=[".env", ".json", ".txt"],
        severity="high",
        description="Azure Storage Account Key"
    ),
]


class SecretScanner:
    """Scanner for detecting secrets in files and repositories."""
    
    def __init__(self, patterns: Optional[List[SecretPattern]] = None,
                 extensions: Optional[List[str]] = None,
                 exclude_dirs: Optional[List[str]] = None):
        self.patterns = patterns or DEFAULT_PATTERNS
        self.extensions = extensions or [
            ".env", ".yaml", ".yml", ".json", ".txt", ".config", 
            ".ini", ".cfg", ".sh", ".py", ".js", ".ts", ".tsx", 
            ".jsx", ".rb", ".go", ".java", ".php", ".key", ".pem"
        ]
        self.exclude_dirs = exclude_dirs or [
            ".git", ".svn", "node_modules", "venv", ".venv", 
            "__pycache__", ".pytest_cache", "dist", "build"
        ]
    
    def should_scan_file(self, file_path: str) -> bool:
        """Check if a file should be scanned."""
        path = Path(file_path)
        
        if path.suffix not in self.extensions:
            return False
        
        for exclude in self.exclude_dirs:
            if exclude in path.parts:
                return False
        
        return True
    
    def scan_file(self, file_path: str) -> List[SecretMatch]:
        """Scan a single file for secrets."""
        matches = []
        
        if not os.path.isfile(file_path):
            return matches
        
        path = Path(file_path)
        if not self.should_scan_file(str(path)):
            return matches
        
        try:
            content = path.read_text(encoding='utf-8', errors='ignore')
        except (PermissionError, OSError):
            return matches
        
        for pattern in self.patterns:
            if path.suffix not in pattern.extensions and "*" not in pattern.extensions:
                continue
            
            for match in pattern.matches(content):
                line_number = content[:match.start()].count('\n') + 1
                lines = content.split('\n')
                context = ""
                if 0 < line_number <= len(lines):
                    context = lines[line_number - 1].strip()
                
                matched_text = match.group(0) if match.groups() else match.group(0)
                
                matches.append(SecretMatch(
                    file_path=str(path),
                    line_number=line_number,
                    secret_type=pattern.name,
                    matched_text=matched_text[:50],
                    context=context[:200]
                ))
        
        return matches
    
    def scan_directory(self, directory: str, recursive: bool = True) -> List[SecretMatch]:
        """Scan a directory for secrets."""
        matches = []
        path = Path(directory)
        
        if recursive:
            for file_path in path.rglob("*"):
                if file_path.is_file():
                    matches.extend(self.scan_file(str(file_path)))
        else:
            for file_path in path.glob("*"):
                if file_path.is_file():
                    matches.extend(self.scan_file(str(file_path)))
        
        return matches
    
    def scan_content(self, content: str, filename: str = "stdin") -> List[SecretMatch]:
        """Scan a string content for secrets."""
        matches = []
        
        for pattern in self.patterns:
            for match in pattern.matches(content):
                line_number = content[:match.start()].count('\n') + 1
                lines = content.split('\n')
                context = ""
                if 0 < line_number <= len(lines):
                    context = lines[line_number - 1].strip()
                
                matched_text = match.group(0) if match.groups() else match.group(0)
                
                matches.append(SecretMatch(
                    file_path=filename,
                    line_number=line_number,
                    secret_type=pattern.name,
                    matched_text=matched_text[:50],
                    context=context[:200]
                ))
        
        return matches
    
    def get_statistics(self, matches: List[SecretMatch]) -> Dict[str, Any]:
        """Get statistics from matches."""
        stats = {
            "total": len(matches),
            "by_type": {},
            "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "by_file": {}
        }
        
        for match in matches:
            stats["by_type"][match.secret_type] = stats["by_type"].get(match.secret_type, 0) + 1
            
            for pattern in self.patterns:
                if pattern.name == match.secret_type:
                    stats["by_severity"][pattern.severity] += 1
                    break
            
            stats["by_file"][match.file_path] = stats["by_file"].get(match.file_path, 0) + 1
        
        return stats
    
    def to_json(self, matches: List[SecretMatch], pretty: bool = True) -> str:
        """Convert matches to JSON."""
        data = [m.to_dict() for m in matches]
        if pretty:
            return json.dumps(data, indent=2, ensure_ascii=False)
        return json.dumps(data, ensure_ascii=False)
    
    def to_text(self, matches: List[SecretMatch]) -> str:
        """Convert matches to human-readable text."""
        if not matches:
            return "No secrets found."
        
        lines = []
        stats = self.get_statistics(matches)
        
        lines.append(f"=== Secrets Scanner Report ===")
        lines.append(f"Total secrets found: {stats['total']}")
        lines.append("")
        
        for match in matches:
            lines.append(f"[{match.secret_type}]")
            lines.append(f"  File: {match.file_path}")
            lines.append(f"  Line: {match.line_number}")
            lines.append(f"  Context: {match.context}")
            lines.append("")
        
        return "\n".join(lines)
