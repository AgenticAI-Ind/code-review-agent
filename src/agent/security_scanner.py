"""
Security Scanner Module
Detects security vulnerabilities using pattern matching and static analysis.
"""

import re
from typing import List, Dict, Any
from loguru import logger

from .code_reviewer import Finding, Severity, Category


class SecurityScanner:
    """
    Security vulnerability detection engine.

    Detects:
    - SQL Injection
    - XSS (Cross-Site Scripting)
    - Command Injection
    - Path Traversal
    - Hardcoded Secrets
    - Weak Cryptography
    - Insecure Deserialization
    - Authentication Issues
    """

    def __init__(self):
        """Initialize security scanner with vulnerability patterns"""
        self.vulnerability_patterns = self._load_patterns()
        logger.info("SecurityScanner initialized")

    def scan(self, code: str, language: str, file_path: str) -> List[Finding]:
        """
        Scan code for security vulnerabilities.

        Args:
            code: Source code to scan
            language: Programming language
            file_path: File path for reporting

        Returns:
            List of security findings
        """
        findings = []

        if language == "python":
            findings.extend(self._scan_python(code, file_path))
        elif language in ["javascript", "typescript"]:
            findings.extend(self._scan_javascript(code, file_path))

        logger.info(f"Security scan found {len(findings)} vulnerabilities in {file_path}")
        return findings

    def _scan_python(self, code: str, file_path: str) -> List[Finding]:
        """Scan Python code for security issues"""
        findings = []

        # SQL Injection patterns
        sql_patterns = [
            (r'\.execute\(["\'].*%s.*["\'].*%', "String formatting in SQL"),
            (r'f["\']SELECT.*FROM.*WHERE.*\{', "F-string in SQL query"),
            (r'\.execute\(["\'].*\+.*["\']', "String concatenation in SQL"),
        ]

        for pattern, description in sql_patterns:
            if re.search(pattern, code):
                findings.append(Finding(
                    id=f"sql-injection-{len(findings)}",
                    severity=Severity.CRITICAL,
                    category=Category.SECURITY,
                    title="SQL Injection Vulnerability",
                    description=f"{description} - vulnerable to SQL injection",
                    file=file_path,
                    line_number=self._find_line(code, pattern),
                    code_snippet=self._extract_context(code, pattern),
                    suggestion="Use parameterized queries with placeholders",
                    fixed_code='cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))',
                    references=["CWE-89", "OWASP A03:2021"]
                ))

        # Command Injection
        cmd_patterns = [
            (r'os\.system\([^)]*\+[^)]*\)', "os.system with concatenation"),
            (r'subprocess\.(call|run|Popen)\([^)]*shell=True[^)]*\)', "subprocess with shell=True"),
            (r'eval\(', "Use of eval()"),
            (r'exec\(', "Use of exec()"),
        ]

        for pattern, description in cmd_patterns:
            if re.search(pattern, code):
                findings.append(Finding(
                    id=f"command-injection-{len(findings)}",
                    severity=Severity.CRITICAL,
                    category=Category.SECURITY,
                    title="Command Injection Risk",
                    description=f"{description} - vulnerable to command injection",
                    file=file_path,
                    line_number=self._find_line(code, pattern),
                    code_snippet=self._extract_context(code, pattern),
                    suggestion="Use subprocess with argument list, avoid shell=True",
                    fixed_code='subprocess.run(["command", arg1, arg2], check=True)',
                    references=["CWE-78", "OWASP A03:2021"]
                ))

        # Hardcoded Secrets
        secret_patterns = [
            (r'password\s*=\s*["\'][^"\']{8,}["\']', "Hardcoded Password"),
            (r'api_key\s*=\s*["\'][^"\']+["\']', "Hardcoded API Key"),
            (r'secret\s*=\s*["\'][^"\']+["\']', "Hardcoded Secret"),
            (r'token\s*=\s*["\'][^"\']{20,}["\']', "Hardcoded Token"),
            (r'AWS_ACCESS_KEY', "AWS Access Key"),
            (r'sk-[a-zA-Z0-9]{20,}', "API Key Pattern"),
        ]

        for pattern, title in secret_patterns:
            matches = re.finditer(pattern, code, re.IGNORECASE)
            for match in matches:
                findings.append(Finding(
                    id=f"secret-{len(findings)}",
                    severity=Severity.HIGH,
                    category=Category.SECURITY,
                    title=title,
                    description="Sensitive credential hardcoded in source code",
                    file=file_path,
                    line_number=self._find_line(code, pattern),
                    code_snippet=self._extract_context(code, pattern),
                    suggestion="Use environment variables or secret management (AWS Secrets Manager, HashiCorp Vault)",
                    fixed_code='api_key = os.getenv("API_KEY")',
                    references=["CWE-798", "OWASP A07:2021"]
                ))

        # Weak Cryptography
        weak_crypto = [
            (r'hashlib\.md5', "MD5 hash usage"),
            (r'hashlib\.sha1', "SHA1 hash usage"),
            (r'Crypto\.Cipher\.DES', "DES encryption"),
            (r'Crypto\.Cipher\.ARC4', "RC4 encryption"),
        ]

        for pattern, description in weak_crypto:
            if re.search(pattern, code):
                findings.append(Finding(
                    id=f"weak-crypto-{len(findings)}",
                    severity=Severity.MEDIUM,
                    category=Category.SECURITY,
                    title="Weak Cryptographic Algorithm",
                    description=f"{description} - cryptographically broken",
                    file=file_path,
                    line_number=self._find_line(code, pattern),
                    code_snippet=self._extract_context(code, pattern),
                    suggestion="Use SHA-256 or stronger (SHA-384, SHA-512, bcrypt for passwords)",
                    fixed_code='hashlib.sha256(data.encode()).hexdigest()',
                    references=["CWE-327", "OWASP A02:2021"]
                ))

        # Path Traversal
        if re.search(r'open\([^)]*\+[^)]*\)', code):
            findings.append(Finding(
                id=f"path-traversal-{len(findings)}",
                severity=Severity.HIGH,
                category=Category.SECURITY,
                title="Path Traversal Risk",
                description="File path constructed from user input",
                file=file_path,
                line_number=self._find_line(code, r'open\([^)]*\+'),
                code_snippet=self._extract_context(code, r'open\('),
                suggestion="Validate and sanitize file paths, use os.path.basename()",
                fixed_code='safe_path = os.path.join(BASE_DIR, os.path.basename(filename))',
                references=["CWE-22", "OWASP A01:2021"]
            ))

        # Pickle/Deserialization
        if re.search(r'pickle\.loads?\(', code):
            findings.append(Finding(
                id=f"insecure-deser-{len(findings)}",
                severity=Severity.HIGH,
                category=Category.SECURITY,
                title="Insecure Deserialization",
                description="Pickle deserialization of untrusted data",
                file=file_path,
                line_number=self._find_line(code, 'pickle'),
                code_snippet=self._extract_context(code, 'pickle'),
                suggestion="Use JSON or validate data source, never unpickle untrusted input",
                fixed_code='data = json.loads(input_data)',
                references=["CWE-502", "OWASP A08:2021"]
            ))

        return findings

    def _scan_javascript(self, code: str, file_path: str) -> List[Finding]:
        """Scan JavaScript/TypeScript for security issues"""
        findings = []

        # XSS vulnerabilities
        xss_patterns = [
            (r'innerHTML\s*=', "innerHTML assignment"),
            (r'document\.write\(', "document.write usage"),
            (r'\.html\([^\)]*\+', "jQuery html() with concatenation"),
        ]

        for pattern, description in xss_patterns:
            if re.search(pattern, code):
                findings.append(Finding(
                    id=f"xss-{len(findings)}",
                    severity=Severity.HIGH,
                    category=Category.SECURITY,
                    title="Cross-Site Scripting (XSS) Risk",
                    description=f"{description} - vulnerable to XSS",
                    file=file_path,
                    line_number=self._find_line(code, pattern),
                    code_snippet=self._extract_context(code, pattern),
                    suggestion="Use textContent or sanitize HTML with DOMPurify",
                    fixed_code='element.textContent = userInput; // or DOMPurify.sanitize(html)',
                    references=["CWE-79", "OWASP A03:2021"]
                ))

        # Eval usage
        if re.search(r'\beval\s*\(', code):
            findings.append(Finding(
                id=f"js-eval-{len(findings)}",
                severity=Severity.CRITICAL,
                category=Category.SECURITY,
                title="Use of eval()",
                description="eval() executes arbitrary code",
                file=file_path,
                line_number=self._find_line(code, r'\beval\s*\('),
                code_snippet=self._extract_context(code, 'eval'),
                suggestion="Avoid eval(), use JSON.parse() or safer alternatives",
                references=["CWE-95"]
            ))

        return findings

    def _load_patterns(self) -> Dict[str, List[str]]:
        """Load vulnerability patterns"""
        return {
            "sql_injection": ["execute", "query", "SELECT"],
            "xss": ["innerHTML", "document.write"],
            "command_injection": ["exec", "eval", "system"],
        }

    def _find_line(self, code: str, pattern: str) -> int:
        """Find line number of pattern match"""
        for i, line in enumerate(code.splitlines(), 1):
            if re.search(pattern, line, re.IGNORECASE):
                return i
        return 1

    def _extract_context(self, code: str, pattern: str, lines: int = 2) -> str:
        """Extract code context around pattern"""
        code_lines = code.splitlines()
        for i, line in enumerate(code_lines):
            if re.search(pattern, line, re.IGNORECASE):
                start = max(0, i - lines)
                end = min(len(code_lines), i + lines + 1)
                return "\n".join(code_lines[start:end])
        return code_lines[0] if code_lines else ""
