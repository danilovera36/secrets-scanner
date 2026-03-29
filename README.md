# Secrets Scanner

[![PyPI Version](https://img.shields.io/pypi/v/secrets-scanner.svg)](https://pypi.org/project/secrets-scanner/)
[![Python Versions](https://img.shields.io/pypi/pyversions/secrets-scanner.svg)](https://pypi.org/project/secrets-scanner/)
[![License](https://img.shields.io/pypi/l/secrets-scanner.svg)](https://pypi.org/project/secrets-scanner/)
[![Build Status](https://github.com/danilo/secrets-scanner/workflows/CI/badge.svg)](https://github.com/danilo/secrets-scanner/actions)
[![Coverage](https://codecov.io/gh/danilo/secrets-scanner/branch/main/graph/badge.svg)](https://codecov.io/gh/danilo/secrets-scanner)

A powerful and configurable secrets/passwords scanner for Git repositories. Detects API keys, tokens, passwords, and other sensitive information in your codebase.

## Features

- **Multiple Secret Types Detection**:
  - AWS Access Keys & Secret Keys
  - GitHub Tokens (PAT, OAuth)
  - Stripe API Keys
  - JWT Tokens
  - Bearer Tokens
  - Private Keys (RSA, DSA, EC)
  - Slack Tokens & Webhooks
  - Google API Keys
  - SendGrid, Twilio, Mailchimp API Keys
  - Database Connection Strings
  - And many more...

- **Multi-format Support**: `.env`, `.json`, `.yaml`, `.yml`, `.txt`, `.config`, `.ini`, `.py`, `.js`, and more
- **Configurable**: Customize via YAML configuration
- **Multiple Output Formats**: Text and JSON output
- **Statistics**: Detailed reporting and statistics

## Installation

### Using pip

```bash
pip install secrets-scanner
```

### Using poetry

```bash
poetry add secrets-scanner
```

### From source

```bash
git clone https://github.com/danilo/secrets-scanner.git
cd secrets-scanner
pip install -e .
```

## Usage

### Command Line

#### Scan a directory

```bash
secrets-scanner scan .
```

#### Scan a specific file

```bash
secrets-scanner scan config/.env
```

#### Output as JSON

```bash
secrets-scanner scan . --format json
```

#### Save output to file

```bash
secrets-scanner scan . -o results.txt
```

#### Show statistics

```bash
secrets-scanner scan . --stats
```

#### List all available patterns

```bash
secrets-scanner list-patterns
```

#### Check a string for secrets

```bash
secrets-scanner check "password=mysecret123"
```

#### Initialize a configuration file

```bash
secrets-scanner init-config .secrets-scanner.yaml
```

### Python API

```python
from secrets_scanner import SecretScanner

scanner = SecretScanner()

# Scan a directory
matches = scanner.scan_directory("/path/to/repo")

# Scan a file
matches = scanner.scan_file("config/.env")

# Scan content directly
content = """
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
STRIPE_KEY=PLACEHOLDER_STRIPE_LIVE_KEYyz
"""
matches = scanner.scan_content(content, filename="test.env")

# Output as JSON
json_output = scanner.to_json(matches)

# Output as text
text_output = scanner.to_text(matches)

# Get statistics
stats = scanner.get_statistics(matches)
print(f"Total secrets found: {stats['total']}")
```

## Configuration

Create a `.secrets-scanner.yaml` file:

```yaml
# File extensions to scan
extensions:
  - .env
  - .yaml
  - .yml
  - .json
  - .txt
  - .config
  - .ini

# Directories to exclude
exclude_dirs:
  - .git
  - node_modules
  - venv
  - __pycache__
  - dist
  - build

# Minimum severity level
severity: medium
```

Then use it with:

```bash
secrets-scanner scan . --config .secrets-scanner.yaml
```

## Exit Codes

- `0`: No secrets found
- `1`: Secrets found

## Development

### Setup

```bash
poetry install
```

### Run Tests

```bash
pytest tests/
```

### Run with Coverage

```bash
pytest --cov=secrets_scanner tests/
```

## Detected Patterns

| Pattern | Severity | Description |
|---------|----------|-------------|
| AWS Access Key | Critical | AWS Access Key ID |
| AWS Secret Key | Critical | AWS Secret Access Key |
| GitHub Token | Critical | GitHub PAT/OAuth Token |
| Stripe API Key | Critical | Stripe API Key |
| JWT Token | High | JSON Web Token |
| Bearer Token | High | Bearer Token |
| Password Assignment | High | Password in config |
| Database Password | Critical | Database password |
| Private Key | Critical | Private key file |
| Slack Token | High | Slack API Token |
| Google API Key | High | Google API Key |
| Connection String | Critical | Database connection string |

## License

MIT License - see LICENSE file for details.

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.
