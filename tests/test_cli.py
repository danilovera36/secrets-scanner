"""Tests for CLI commands."""

import os
import json
import tempfile
import pytest
from click.testing import CliRunner

from secrets_scanner.cli import cli


runner = CliRunner()


class TestCLI:
    """Tests for CLI commands."""
    
    def test_cli_help(self):
        """Test CLI help output."""
        result = runner.invoke(cli, ['--help'])
        assert result.exit_code == 0
        assert "Secrets Scanner" in result.output
    
    def test_cli_version(self):
        """Test CLI version output."""
        result = runner.invoke(cli, ['--version'])
        assert result.exit_code == 0
        assert "1.0.0" in result.output
    
    def test_scan_command_help(self):
        """Test scan command help."""
        result = runner.invoke(cli, ['scan', '--help'])
        assert result.exit_code == 0
        assert "Scan a file or directory" in result.output
    
    def test_scan_file(self):
        """Test scanning a file with secrets."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.env', delete=False) as f:
            f.write('API_KEY="sk_live_abcdefghijklmnopqrstuv"\n')
            f.write('PASSWORD="secretpassword123"\n')
            temp_path = f.name
        
        try:
            result = runner.invoke(cli, ['scan', temp_path, '--format', 'text'])
            assert result.exit_code == 1
            assert "sk_live_" in result.output or "secrets found" in result.output.lower()
        finally:
            os.unlink(temp_path)
    
    def test_scan_file_json_output(self):
        """Test scanning a file with JSON output."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.env', delete=False) as f:
            f.write('GITHUB_TOKEN="ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"\n')
            temp_path = f.name
        
        try:
            result = runner.invoke(cli, ['scan', temp_path, '--format', 'json'])
            assert result.exit_code == 1
            assert '"secret_type"' in result.output
        finally:
            os.unlink(temp_path)
    
    def test_scan_directory(self):
        """Test scanning a directory."""
        with tempfile.TemporaryDirectory() as tmpdir:
            env_file = os.path.join(tmpdir, "config.env")
            with open(env_file, 'w') as f:
                f.write('PASSWORD="secret123"\n')
            
            result = runner.invoke(cli, ['scan', tmpdir, '--format', 'json'])
            assert '"file_path"' in result.output
    
    def test_scan_no_recursive(self):
        """Test scanning without recursion."""
        with tempfile.TemporaryDirectory() as tmpdir:
            subdir = os.path.join(tmpdir, "subdir")
            os.makedirs(subdir)
            
            env_file = os.path.join(subdir, ".env")
            with open(env_file, 'w') as f:
                f.write('PASSWORD="secret123"\n')
            
            result = runner.invoke(cli, ['scan', tmpdir, '--no-recursive'])
            assert result.exit_code == 0
    
    def test_scan_output_file(self):
        """Test scanning and saving output to file."""
        with tempfile.TemporaryDirectory() as tmpdir:
            env_file = os.path.join(tmpdir, ".env")
            with open(env_file, 'w') as f:
                f.write('API_KEY="test123"\n')
            
            output_file = os.path.join(tmpdir, "output.txt")
            result = runner.invoke(cli, ['scan', tmpdir, '-o', output_file])
            
            assert os.path.exists(output_file)
            with open(output_file, 'r') as f:
                content = f.read()
            assert len(content) > 0
    
    def test_scan_verbose(self):
        """Test verbose output."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as f:
            f.write("no secrets here\n")
            temp_path = f.name
        
        try:
            result = runner.invoke(cli, ['scan', temp_path, '--verbose'])
            assert "Scanned:" in result.output
        finally:
            os.unlink(temp_path)
    
    def test_scan_stats(self):
        """Test statistics output."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.env', delete=False) as f:
            f.write('KEY="value"\n')
            temp_path = f.name
        
        try:
            result = runner.invoke(cli, ['scan', temp_path, '--stats'])
            assert '"total"' in result.output
        finally:
            os.unlink(temp_path)
    
    def test_list_patterns(self):
        """Test listing patterns."""
        result = runner.invoke(cli, ['list-patterns'])
        assert result.exit_code == 0
        assert "Available Detection Patterns" in result.output
    
    def test_list_patterns_json(self):
        """Test listing patterns in JSON."""
        result = runner.invoke(cli, ['list-patterns', '--format', 'json'])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert isinstance(data, list)
        assert len(data) > 0
    
    def test_check_command(self):
        """Test check command for string content."""
        result = runner.invoke(cli, ['check', 'password=supersecret'])
        assert result.exit_code == 1
        assert "secrets found" in result.output.lower() or "secret" in result.output.lower()
    
    def test_check_command_no_secrets(self):
        """Test check command with no secrets."""
        result = runner.invoke(cli, ['check', 'hello world'])
        assert result.exit_code == 0
    
    def test_init_config(self):
        """Test config initialization."""
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = os.path.join(tmpdir, "config.yaml")
            result = runner.invoke(cli, ['init-config', config_path])
            assert result.exit_code == 0
            assert os.path.exists(config_path)
    
    def test_init_config_force(self):
        """Test config initialization with force."""
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = os.path.join(tmpdir, "config.yaml")
            with open(config_path, 'w') as f:
                f.write("existing\n")
            
            result = runner.invoke(cli, ['init-config', config_path, '--force'])
            assert result.exit_code == 0
    
    def test_init_config_existing(self):
        """Test config initialization without force fails."""
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = os.path.join(tmpdir, "config.yaml")
            with open(config_path, 'w') as f:
                f.write("existing\n")
            
            result = runner.invoke(cli, ['init-config', config_path])
            assert result.exit_code == 1
            assert "already exists" in result.output.lower()
    
    def test_scan_with_config(self):
        """Test scanning with custom config."""
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = os.path.join(tmpdir, "config.yaml")
            with open(config_path, 'w') as f:
                f.write("extensions:\n  - .env\n")
            
            env_file = os.path.join(tmpdir, "test.env")
            with open(env_file, 'w') as f:
                f.write('PASSWORD="secret"\n')
            
            result = runner.invoke(cli, ['scan', tmpdir, '-c', config_path])
            assert result.exit_code in [0, 1]
