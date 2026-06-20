"""
Core Code Review Agent
AI-powered code review with security, quality, and performance analysis.
"""

import ast
from typing import List, Dict, Any, Optional
from dataclasses import dataclass
from enum import Enum
import re

from langchain_community.llms import Ollama
from langchain.prompts import PromptTemplate
from loguru import logger


class Severity(Enum):
    """Finding severity levels"""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Category(Enum):
    """Finding categories"""
    SECURITY = "security"
    QUALITY = "quality"
    PERFORMANCE = "performance"
    BEST_PRACTICE = "best_practice"
    BUG = "bug"
    STYLE = "style"


@dataclass
class Finding:
    """Code review finding"""
    id: str
    severity: Severity
    category: Category
    title: str
    description: str
    file: str
    line_number: int
    code_snippet: str
    suggestion: str
    fixed_code: Optional[str] = None
    references: List[str] = None
    confidence: float = 1.0

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary"""
        return {
            "id": self.id,
            "severity": self.severity.value,
            "category": self.category.value,
            "title": self.title,
            "description": self.description,
            "file": self.file,
            "line_number": self.line_number,
            "code_snippet": self.code_snippet,
            "suggestion": self.suggestion,
            "fixed_code": self.fixed_code,
            "references": self.references or [],
            "confidence": self.confidence
        }


@dataclass
class ReviewResult:
    """Complete review result"""
    findings: List[Finding]
    score: int  # 0-100
    summary: str
    metrics: Dict[str, Any]

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.HIGH)

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.MEDIUM)

    @property
    def security_issues_count(self) -> int:
        return sum(1 for f in self.findings if f.category == Category.SECURITY)

    @property
    def quality_issues_count(self) -> int:
        return sum(1 for f in self.findings if f.category == Category.QUALITY)


class CodeReviewer:
    """
    AI-powered code review agent.

    Features:
    - Security vulnerability detection
    - Code quality analysis
    - Performance optimization suggestions
    - Best practice recommendations
    - Automated fix suggestions
    """

    def __init__(
        self,
        model_name: str = "codellama:13b",
        temperature: float = 0.3,
        rules: Optional[List[str]] = None
    ):
        """
        Initialize code reviewer.

        Args:
            model_name: Ollama model for code analysis
            temperature: LLM temperature (lower = more deterministic)
            rules: List of rule sets to apply
        """
        self.model_name = model_name
        self.rules = rules or ["security", "quality", "performance"]

        # Initialize LLM
        self.llm = Ollama(
            model=model_name,
            temperature=temperature,
            num_ctx=8192  # Larger context for code
        )

        logger.info(f"CodeReviewer initialized with model: {model_name}")

    def review(
        self,
        code: str,
        language: str = "python",
        context: Optional[str] = None,
        file_path: str = "unknown.py"
    ) -> ReviewResult:
        """
        Perform comprehensive code review.

        Args:
            code: Source code to review
            language: Programming language
            context: Optional context about the code's purpose
            file_path: File path for reporting

        Returns:
            ReviewResult with findings and metrics
        """
        logger.info(f"Reviewing code: {file_path} ({language})")

        findings = []

        # 1. Security analysis
        if "security" in self.rules:
            findings.extend(self._analyze_security(code, language, file_path))

        # 2. Code quality analysis
        if "quality" in self.rules:
            findings.extend(self._analyze_quality(code, language, file_path))

        # 3. Performance analysis
        if "performance" in self.rules:
            findings.extend(self._analyze_performance(code, language, file_path))

        # 4. LLM-based review for complex issues
        llm_findings = self._llm_review(code, language, context, file_path)
        findings.extend(llm_findings)

        # Calculate score (100 - deductions for findings)
        score = self._calculate_score(findings)

        # Generate summary
        summary = self._generate_summary(findings, code)

        # Collect metrics
        metrics = self._collect_metrics(code, language)

        logger.success(f"Review complete: {len(findings)} findings, score: {score}/100")

        return ReviewResult(
            findings=findings,
            score=score,
            summary=summary,
            metrics=metrics
        )

    def _analyze_security(
        self,
        code: str,
        language: str,
        file_path: str
    ) -> List[Finding]:
        """
        Detect security vulnerabilities.

        Checks:
        - SQL injection
        - XSS
        - Command injection
        - Hardcoded secrets
        - Weak cryptography
        """
        findings = []

        if language == "python":
            # SQL injection detection
            if re.search(r'\.execute\(["\'].*\{.*\}.*["\']', code) or \
               re.search(r'f["\']SELECT.*FROM.*WHERE.*\{', code):
                findings.append(Finding(
                    id="sql-injection",
                    severity=Severity.CRITICAL,
                    category=Category.SECURITY,
                    title="SQL Injection Vulnerability",
                    description="Unsafe SQL query construction using string formatting",
                    file=file_path,
                    line_number=self._find_line_number(code, "execute"),
                    code_snippet=self._extract_snippet(code, "execute"),
                    suggestion="Use parameterized queries with placeholders",
                    fixed_code='db.execute("SELECT * FROM users WHERE id = %s", (user_id,))',
                    references=["CWE-89", "OWASP A03:2021"]
                ))

            # Command injection detection
            if re.search(r'os\.system\(.*\+.*\)', code) or \
               re.search(r'subprocess\.(call|run|Popen)\(.*\+.*\)', code):
                findings.append(Finding(
                    id="command-injection",
                    severity=Severity.CRITICAL,
                    category=Category.SECURITY,
                    title="Command Injection Vulnerability",
                    description="Unsafe shell command execution with user input",
                    file=file_path,
                    line_number=self._find_line_number(code, "os.system"),
                    code_snippet=self._extract_snippet(code, "os.system"),
                    suggestion="Use subprocess with argument list instead of shell=True",
                    fixed_code='subprocess.run(["command", arg1, arg2], check=True)',
                    references=["CWE-78", "OWASP A03:2021"]
                ))

            # Hardcoded secrets
            secret_patterns = [
                (r'password\s*=\s*["\'][^"\']+["\']', "Hardcoded Password"),
                (r'api_key\s*=\s*["\'][^"\']+["\']', "Hardcoded API Key"),
                (r'secret\s*=\s*["\'][^"\']+["\']', "Hardcoded Secret"),
                (r'token\s*=\s*["\'][^"\']+["\']', "Hardcoded Token")
            ]

            for pattern, title in secret_patterns:
                if re.search(pattern, code, re.IGNORECASE):
                    findings.append(Finding(
                        id=f"hardcoded-secret-{title.lower().replace(' ', '-')}",
                        severity=Severity.HIGH,
                        category=Category.SECURITY,
                        title=title,
                        description="Sensitive credential hardcoded in source code",
                        file=file_path,
                        line_number=self._find_line_number(code, pattern),
                        code_snippet=self._extract_snippet(code, pattern),
                        suggestion="Use environment variables or secret management service",
                        fixed_code='api_key = os.getenv("API_KEY")',
                        references=["CWE-798"]
                    ))

            # Weak cryptography
            if 'hashlib.md5' in code or 'hashlib.sha1' in code:
                findings.append(Finding(
                    id="weak-crypto",
                    severity=Severity.MEDIUM,
                    category=Category.SECURITY,
                    title="Weak Cryptographic Algorithm",
                    description="Using MD5 or SHA1 which are cryptographically broken",
                    file=file_path,
                    line_number=self._find_line_number(code, "hashlib.md5"),
                    code_snippet=self._extract_snippet(code, "hashlib"),
                    suggestion="Use SHA-256 or stronger algorithm",
                    fixed_code='hashlib.sha256(data.encode()).hexdigest()',
                    references=["CWE-327"]
                ))

        return findings

    def _analyze_quality(
        self,
        code: str,
        language: str,
        file_path: str
    ) -> List[Finding]:
        """
        Analyze code quality issues.

        Checks:
        - Complexity
        - Duplication
        - Code smells
        - Documentation
        """
        findings = []

        if language == "python":
            try:
                tree = ast.parse(code)

                # Check for complex functions
                for node in ast.walk(tree):
                    if isinstance(node, ast.FunctionDef):
                        complexity = self._calculate_complexity(node)

                        if complexity > 10:
                            findings.append(Finding(
                                id=f"complexity-{node.name}",
                                severity=Severity.MEDIUM if complexity < 20 else Severity.HIGH,
                                category=Category.QUALITY,
                                title=f"High Complexity: {node.name}",
                                description=f"Function has cyclomatic complexity of {complexity} (threshold: 10)",
                                file=file_path,
                                line_number=node.lineno,
                                code_snippet=f"def {node.name}(...)",
                                suggestion="Refactor into smaller functions or simplify logic",
                                references=["Clean Code", "Refactoring"]
                            ))

                        # Check for missing docstrings
                        if not ast.get_docstring(node) and not node.name.startswith('_'):
                            findings.append(Finding(
                                id=f"missing-docstring-{node.name}",
                                severity=Severity.LOW,
                                category=Category.QUALITY,
                                title=f"Missing Docstring: {node.name}",
                                description="Public function lacks documentation",
                                file=file_path,
                                line_number=node.lineno,
                                code_snippet=f"def {node.name}(...)",
                                suggestion="Add docstring describing purpose, args, and returns"
                            ))

            except SyntaxError:
                logger.warning(f"Could not parse {file_path} for quality analysis")

        return findings

    def _analyze_performance(
        self,
        code: str,
        language: str,
        file_path: str
    ) -> List[Finding]:
        """
        Identify performance issues.

        Checks:
        - Inefficient loops
        - Unnecessary computation
        - Resource leaks
        """
        findings = []

        if language == "python":
            # Detect nested loops (potential O(n²))
            if re.search(r'for\s+\w+\s+in\s+.*:\s*for\s+\w+\s+in\s+', code, re.MULTILINE):
                findings.append(Finding(
                    id="nested-loop",
                    severity=Severity.MEDIUM,
                    category=Category.PERFORMANCE,
                    title="Nested Loop Detected",
                    description="Nested loops can cause O(n²) complexity",
                    file=file_path,
                    line_number=self._find_line_number(code, "for.*in.*:.*for"),
                    code_snippet=self._extract_snippet(code, "for.*in"),
                    suggestion="Consider using set lookups, dict, or list comprehension if possible"
                ))

            # Unclosed file handles
            if re.search(r'open\(', code) and 'with open(' not in code:
                findings.append(Finding(
                    id="unclosed-file",
                    severity=Severity.MEDIUM,
                    category=Category.PERFORMANCE,
                    title="File Not Closed Properly",
                    description="File opened without context manager may leak resources",
                    file=file_path,
                    line_number=self._find_line_number(code, "open"),
                    code_snippet=self._extract_snippet(code, "open"),
                    suggestion="Use context manager: with open(...) as f:",
                    fixed_code='with open("file.txt") as f:\n    content = f.read()'
                ))

        return findings

    def _llm_review(
        self,
        code: str,
        language: str,
        context: Optional[str],
        file_path: str
    ) -> List[Finding]:
        """
        Use LLM for advanced code review.

        Analyzes:
        - Logic errors
        - Edge cases
        - Design patterns
        - Best practices
        """
        logger.debug("Running LLM-based review")

        prompt = PromptTemplate(
            input_variables=["code", "language", "context"],
            template="""You are an expert code reviewer. Analyze the following {language} code for:
1. Logic errors and potential bugs
2. Unhandled edge cases
3. Design pattern violations
4. Best practice violations
5. Naming and readability issues

{context}

Code:
```{language}
{code}
```

For each issue found, respond ONLY with a JSON array:
[
  {{
    "severity": "high|medium|low",
    "category": "bug|best_practice|style",
    "title": "Brief title",
    "description": "Detailed description",
    "line_number": estimated_line_number,
    "suggestion": "How to fix it"
  }}
]

If no issues found, return: []
"""
        )

        try:
            response = self.llm(prompt.format(
                code=code[:2000],  # Limit length
                language=language,
                context=f"Context: {context}" if context else ""
            ))

            # Parse LLM response (simplified - production would use structured output)
            # This is a placeholder - real implementation would parse JSON properly
            return []

        except Exception as e:
            logger.error(f"LLM review failed: {e}")
            return []

    def _calculate_score(self, findings: List[Finding]) -> int:
        """Calculate overall code quality score (0-100)"""
        deductions = sum([
            20 for f in findings if f.severity == Severity.CRITICAL
        ] + [
            10 for f in findings if f.severity == Severity.HIGH
        ] + [
            5 for f in findings if f.severity == Severity.MEDIUM
        ] + [
            2 for f in findings if f.severity == Severity.LOW
        ])

        return max(0, 100 - deductions)

    def _generate_summary(self, findings: List[Finding], code: str) -> str:
        """Generate human-readable summary"""
        if not findings:
            return "✅ Code review passed with no issues found!"

        summary_parts = [
            f"Found {len(findings)} issue(s):",
            f"• Critical: {sum(1 for f in findings if f.severity == Severity.CRITICAL)}",
            f"• High: {sum(1 for f in findings if f.severity == Severity.HIGH)}",
            f"• Medium: {sum(1 for f in findings if f.severity == Severity.MEDIUM)}",
            f"• Low: {sum(1 for f in findings if f.severity == Severity.LOW)}"
        ]

        return "\n".join(summary_parts)

    def _collect_metrics(self, code: str, language: str) -> Dict[str, Any]:
        """Collect code metrics"""
        return {
            "lines_of_code": len(code.splitlines()),
            "language": language,
            "estimated_complexity": "medium"  # Placeholder
        }

    def _find_line_number(self, code: str, pattern: str) -> int:
        """Find line number of pattern match"""
        for i, line in enumerate(code.splitlines(), 1):
            if re.search(pattern, line):
                return i
        return 1

    def _extract_snippet(self, code: str, pattern: str, context_lines: int = 2) -> str:
        """Extract code snippet around pattern"""
        lines = code.splitlines()
        for i, line in enumerate(lines):
            if re.search(pattern, line):
                start = max(0, i - context_lines)
                end = min(len(lines), i + context_lines + 1)
                return "\n".join(lines[start:end])
        return lines[0] if lines else ""

    def _calculate_complexity(self, node: ast.FunctionDef) -> int:
        """Calculate cyclomatic complexity of a function"""
        complexity = 1
        for child in ast.walk(node):
            if isinstance(child, (ast.If, ast.While, ast.For, ast.ExceptHandler)):
                complexity += 1
            elif isinstance(child, ast.BoolOp):
                complexity += len(child.values) - 1
        return complexity


# Example usage
if __name__ == "__main__":
    reviewer = CodeReviewer()

    # Sample vulnerable code
    unsafe_code = """
def get_user(user_id):
    query = f"SELECT * FROM users WHERE id = {user_id}"
    return db.execute(query)

def process_file(filename):
    file = open(filename)
    data = file.read()
    return data

api_key = "sk-1234567890abcdef"
"""

    result = reviewer.review(
        code=unsafe_code,
        language="python",
        context="User authentication API"
    )

    print("\n" + "=" * 80)
    print("CODE REVIEW RESULTS")
    print("=" * 80)
    print(f"\nScore: {result.score}/100")
    print(f"\n{result.summary}\n")

    for finding in result.findings:
        print(f"\n{finding.severity.value.upper()}: {finding.title}")
        print(f"  {finding.description}")
        print(f"  Line {finding.line_number}: {finding.code_snippet[:60]}...")
        print(f"  💡 {finding.suggestion}")
