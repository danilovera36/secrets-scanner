"""Tests for SecretScanner."""

import os
import tempfile
import pytest
from pathlib import Path

from secrets_scanner.scanner import (
    SecretScanner, SecretPattern, SecretMatch, DEFAULT_PATTERNS
)


class TestSecretPattern:
    """Tests for SecretPattern class."""
    
    def test_pattern_initialization(self):
        """Test pattern can be initialized with required parameters."""
        pattern = SecretPattern(
            name="Test Pattern",
            pattern=r"test-pattern-\d+",
            extensions=[".txt"],
            severity="high",
            description="A test pattern"
        )
        assert pattern.name == "Test Pattern"
        assert pattern.severity == "high"
        assert ".txt" in pattern.extensions
    
    def test_pattern_matches(self):
        """Test pattern matching functionality."""
        pattern = SecretPattern(
            name="Test",
            pattern=r"password\s*[=:]\s*(\S+)",
            extensions=[".txt"]
        )
        matches = pattern.matches("password = supersecret")
        assert len(matches) == 1
        assert matches[0].group(1) == "supersecret"
    
    def test_pattern_case_insensitive(self):
        """Test pattern is case insensitive."""
        pattern = SecretPattern(
            name="Test",
            pattern=r"password",
            extensions=[".txt"]
        )
        matches = pattern.matches("PASSWORD = test123")
        assert len(matches) == 1


class TestSecretScanner:
    """Tests for SecretScanner class."""
    
    def test_scanner_initialization(self):
        """Test scanner can be initialized with custom parameters."""
        scanner = SecretScanner(
            extensions=[".env", ".txt"],
            exclude_dirs=[".git", "node_modules"]
        )
        assert ".env" in scanner.extensions
        assert ".git" in scanner.exclude_dirs
    
    def test_should_scan_file_allowed_extension(self):
        """Test file with allowed extension is scanned."""
        scanner = SecretScanner(extensions=[".env", ".txt"])
        assert scanner.should_scan_file("test.env") is True
        assert scanner.should_scan_file("test.txt") is True
    
    def test_should_scan_file_excluded_extension(self):
        """Test file with excluded extension is not scanned."""
        scanner = SecretScanner(extensions=[".env"])
        assert scanner.should_scan_file("test.txt") is False
    
    def test_should_scan_file_excluded_dir(self):
        """Test file in excluded directory is not scanned."""
        scanner = SecretScanner(exclude_dirs=[".git", "node_modules"])
        assert scanner.should_scan_file(".git/config") is False
        assert scanner.should_scan_file("node_modules/package.json") is False
    
    def test_should_scan_file_allowed_dir(self):
        """Test file in allowed directory is scanned."""
        scanner = SecretScanner(exclude_dirs=[".git"])
        assert scanner.should_scan_file("src/app.py") is True


class TestSecretDetection:
    """Tests for secret detection functionality."""
    
    def test_detect_aws_access_key(self):
        """Test detection of AWS Access Key ID."""
        scanner = SecretScanner()
        content = "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE"
        matches = scanner.scan_content(content, "test.env")
        
        found = any(m.secret_type == "AWS Access Key" for m in matches)
        assert found is True
    
    def test_detect_github_token(self):
        """Test detection of GitHub token."""
        scanner = SecretScanner()
        content = "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
        matches = scanner.scan_content(content, "test.env")
        
        found = any(m.secret_type == "GitHub Token" for m in matches)
        assert found is True
    
    def test_detect_stripe_key(self):
        """Test detection of Stripe API key."""
        sk_test = "sk_test_REDACTED_FOR_TESTING"
        scanner = SecretScanner()
        matches = scanner.scan_content(f"STRIPE_KEY={sk_test}", "test.env")
        
        found = any(m.secret_type == "Stripe API Key" for m in matches)
        assert found is True
    
    def test_detect_jwt_token(self):
        """Test detection of JWT token."""
        scanner = SecretScanner()
        content = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        matches = scanner.scan_content(content, "test.txt")
        
        found = any(m.secret_type == "JWT Token" for m in matches)
        assert found is True
    
    def test_detect_password(self):
        """Test detection of password assignment."""
        scanner = SecretScanner()
        content = 'password = "mysecretpassword123"'
        matches = scanner.scan_content(content, "config.txt")
        
        found = any(m.secret_type == "Password Assignment" for m in matches)
        assert found is True
    
    def test_detect_private_key(self):
        """Test detection of private key."""
        scanner = SecretScanner()
        content = "-----BEGIN RSA PRIVATE KEY-----\nMIIEogIBAAKCAQEA0Z3...\n-----END RSA PRIVATE KEY-----"
        matches = scanner.scan_content(content, "key.pem")
        
        found = any(m.secret_type == "Private Key" for m in matches)
        assert found is True
    
    def test_detect_slack_token(self):
        """Test detection of Slack token."""
        scanner = SecretScanner()
        content = "PLACEHOLDER_SLACK_TOKENAbCdEfGhIjKlMnOpQrStUvWx"
        matches = scanner.scan_content(content, "test.env")
        
        found = any(m.secret_type == "Slack Token" for m in matches)
        assert found is True
    
    def test_detect_google_api_key(self):
        """Test detection of Google API key."""
        scanner = SecretScanner()
        content = "AIzaSyD1234567890abcdefghijklmnopqrstuvwxyz123"
        matches = scanner.scan_content(content, "test.env")
        
        found = any(m.secret_type == "Google API Key" for m in matches)
        assert found is True
    
    def test_detect_database_connection_string(self):
        """Test detection of database connection string."""
        scanner = SecretScanner()
        content = "postgres://user:password@localhost:5432/dbname"
        matches = scanner.scan_content(content, "config.env")
        
        found = any(m.secret_type == "Connection String" for m in matches)
        assert found is True
    
    def test_detect_sendgrid_key(self):
        """Test detection of SendGrid API key."""
        scanner = SecretScanner()
        content = "SG.xxxxxxxxxxxxxxxxxxxxxx.xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
        matches = scanner.scan_content(content, "test.env")
        
        found = any(m.secret_type == "SendGrid API Key" for m in matches)
        assert found is True


class TestFileScanning:
    """Tests for file scanning functionality."""
    
    def test_scan_file_success(self):
        """Test scanning a file with secrets."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.env', delete=False) as f:
            f.write('API_KEY="PLACEHOLDER_STRIPE_LIVE_KEY"\n')
            f.write('DATABASE_URL="postgresql://user:pass@localhost:5432/db"\n')
            temp_path = f.name
        
        try:
            scanner = SecretScanner()
            matches = scanner.scan_file(temp_path)
            assert len(matches) >= 2
        finally:
            os.unlink(temp_path)
    
    def test_scan_file_no_secrets(self):
        """Test scanning a file without secrets."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as f:
            f.write("This is just regular text with no secrets.\n")
            temp_path = f.name
        
        try:
            scanner = SecretScanner()
            matches = scanner.scan_file(temp_path)
            assert len(matches) == 0
        finally:
            os.unlink(temp_path)
    
    def test_scan_directory(self):
        """Test scanning a directory."""
        with tempfile.TemporaryDirectory() as tmpdir:
            env_file = Path(tmpdir) / ".env"
            env_file.write_text('AWS_KEY="AKIAIOSFODNN7EXAMPLE"\n')
            
            txt_file = Path(tmpdir) / "secrets.txt"
            txt_file.write_text("password = secret123\n")
            
            scanner = SecretScanner()
            matches = scanner.scan_directory(tmpdir)
            assert len(matches) >= 1


class TestOutput:
    """Tests for output formatting."""
    
    def test_to_json(self):
        """Test JSON output generation."""
        scanner = SecretScanner()
        matches = [SecretMatch(
            file_path="test.env",
            line_number=1,
            secret_type="API Key",
            matched_text="sk_test_xxx",
            context="API_KEY=sk_test_xxx"
        )]
        
        json_output = scanner.to_json(matches)
        assert '"file_path"' in json_output
        assert '"secret_type"' in json_output
    
    def test_to_text(self):
        """Test text output generation."""
        scanner = SecretScanner()
        matches = [SecretMatch(
            file_path="test.env",
            line_number=1,
            secret_type="API Key",
            matched_text="sk_test_xxx",
            context="API_KEY=sk_test_xxx"
        )]
        
        text_output = scanner.to_text(matches)
        assert "test.env" in text_output
        assert "API Key" in text_output
    
    def test_to_text_no_matches(self):
        """Test text output when no matches found."""
        scanner = SecretScanner()
        text_output = scanner.to_text([])
        assert "No secrets found" in text_output


class TestStatistics:
    """Tests for statistics generation."""
    
    def test_get_statistics(self):
        """Test statistics calculation."""
        scanner = SecretScanner()
        matches = [
            SecretMatch("a.env", 1, "AWS Access Key", "key1", "context"),
            SecretMatch("b.env", 2, "Password", "pass1", "context"),
            SecretMatch("a.env", 3, "AWS Access Key", "key2", "context"),
        ]
        
        stats = scanner.get_statistics(matches)
        
        assert stats["total"] == 3
        assert stats["by_type"]["AWS Access Key"] == 2
        assert stats["by_type"]["Password"] == 1
        assert stats["by_file"]["a.env"] == 2
        assert stats["by_file"]["b.env"] == 1


class TestEdgeCases:
    """Tests for edge cases."""
    
    def test_scan_nonexistent_file(self):
        """Test scanning a nonexistent file returns empty."""
        scanner = SecretScanner()
        matches = scanner.scan_file("/nonexistent/file.env")
        assert len(matches) == 0
    
    def test_empty_file(self):
        """Test scanning an empty file."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.env', delete=False) as f:
            temp_path = f.name
        
        try:
            scanner = SecretScanner()
            matches = scanner.scan_file(temp_path)
            assert len(matches) == 0
        finally:
            os.unlink(temp_path)
    
    def test_binary_file(self):
        """Test scanning a binary file doesn't cause errors."""
        with tempfile.NamedTemporaryFile(mode='wb', suffix='.bin', delete=False) as f:
            f.write(b'\x00\x01\x02\x03\x04\x05')
            temp_path = f.name
        
        try:
            scanner = SecretScanner()
            matches = scanner.scan_file(temp_path)
            assert len(matches) == 0
        finally:
            os.unlink(temp_path)
