"""
Tests for SecurityScanner
"""

import pytest
from src.agent import SecurityScanner, Severity, Category


def test_security_scanner_init():
    """Test SecurityScanner initialization"""
    scanner = SecurityScanner()
    assert scanner is not None


def test_command_injection_detection():
    """Test command injection detection"""
    scanner = SecurityScanner()

    vulnerable_code = """
import os
user_input = request.args.get('file')
os.system(f'cat {user_input}')
"""

    findings = scanner.scan(vulnerable_code, "python", "test.py")

    cmd_injection = [f for f in findings if 'command' in f.title.lower()]
    assert len(cmd_injection) > 0
    assert any(f.severity == Severity.CRITICAL for f in cmd_injection)


def test_weak_crypto_detection():
    """Test weak cryptography detection"""
    scanner = SecurityScanner()

    vulnerable_code = """
import hashlib
password_hash = hashlib.md5(password.encode()).hexdigest()
"""

    findings = scanner.scan(vulnerable_code, "python", "test.py")

    crypto_findings = [f for f in findings if 'crypto' in f.title.lower()]
    assert len(crypto_findings) > 0


def test_path_traversal_detection():
    """Test path traversal detection"""
    scanner = SecurityScanner()

    vulnerable_code = """
filename = request.args.get('file')
with open('/data/' + filename) as f:
    content = f.read()
"""

    findings = scanner.scan(vulnerable_code, "python", "test.py")

    path_findings = [f for f in findings if 'path' in f.title.lower()]
    assert len(path_findings) > 0


def test_javascript_xss_detection():
    """Test XSS detection in JavaScript"""
    scanner = SecurityScanner()

    vulnerable_code = """
const user_input = getInput();
document.getElementById('output').innerHTML = user_input;
"""

    findings = scanner.scan(vulnerable_code, "javascript", "test.js")

    xss_findings = [f for f in findings if 'xss' in f.title.lower()]
    assert len(xss_findings) > 0


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
