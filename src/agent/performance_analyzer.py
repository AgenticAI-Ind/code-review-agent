"""
Performance Analyzer
Identifies performance issues, bottlenecks, and optimization opportunities.
"""

import ast
import re
from typing import List, Dict, Any
from loguru import logger

from .code_reviewer import Finding, Severity, Category


class PerformanceAnalyzer:
    """
    Performance analysis engine.

    Identifies:
    - N+1 query problems
    - Inefficient algorithms
    - Memory leaks
    - Unnecessary computation
    - Blocking operations
    - Resource contention
    """

    def __init__(self):
        """Initialize performance analyzer"""
        logger.info("PerformanceAnalyzer initialized")

    def analyze(self, code: str, language: str, file_path: str) -> List[Finding]:
        """
        Analyze code for performance issues.

        Args:
            code: Source code to analyze
            language: Programming language
            file_path: File path for reporting

        Returns:
            List of performance findings
        """
        findings = []

        if language == "python":
            findings.extend(self._analyze_python(code, file_path))
        elif language in ["javascript", "typescript"]:
            findings.extend(self._analyze_javascript(code, file_path))

        logger.info(f"Performance analysis found {len(findings)} issues in {file_path}")
        return findings

    def _analyze_python(self, code: str, file_path: str) -> List[Finding]:
        """Analyze Python performance issues"""
        findings = []

        # Nested loops (potential O(n²) or worse)
        nested_loop_pattern = r'for\s+\w+\s+in\s+[^:]+:\s*\n\s+.*for\s+\w+\s+in\s+'
        if re.search(nested_loop_pattern, code):
            findings.append(Finding(
                id="nested-loops",
                severity=Severity.MEDIUM,
                category=Category.PERFORMANCE,
                title="Nested Loops Detected",
                description="Nested loops can result in O(n²) or O(n³) complexity",
                file=file_path,
                line_number=self._find_line(code, nested_loop_pattern),
                code_snippet=self._extract_context(code, nested_loop_pattern),
                suggestion="Consider using set/dict lookups (O(1)), list comprehension, or algorithmic optimization",
                fixed_code="# Example: Use set for O(1) lookup\nitems_set = set(items)\nfor item in data:\n    if item in items_set:  # O(1) instead of O(n)"
            ))

        # Unclosed file handles
        file_open_patterns = [
            (r'=\s*open\([^)]+\)', "File opened without context manager"),
            (r'open\([^)]+\)\.read', "File read without context manager"),
        ]

        for pattern, description in file_open_patterns:
            if re.search(pattern, code) and 'with open(' not in code:
                findings.append(Finding(
                    id="unclosed-file",
                    severity=Severity.MEDIUM,
                    category=Category.PERFORMANCE,
                    title="Resource Leak: Unclosed File",
                    description=f"{description} - may leak file descriptors",
                    file=file_path,
                    line_number=self._find_line(code, pattern),
                    code_snippet=self._extract_context(code, pattern),
                    suggestion="Use context manager to ensure file is closed",
                    fixed_code='with open("file.txt") as f:\n    content = f.read()',
                    references=["PEP 343"]
                ))

        # String concatenation in loops
        if re.search(r'for\s+.*:\s*\n\s+.*\+=.*["\']', code):
            findings.append(Finding(
                id="string-concat-loop",
                severity=Severity.MEDIUM,
                category=Category.PERFORMANCE,
                title="String Concatenation in Loop",
                description="String concatenation in loops creates many temporary objects",
                file=file_path,
                line_number=self._find_line(code, r'\+=.*["\']'),
                code_snippet=self._extract_context(code, r'\+=.*["\']'),
                suggestion="Use list and join(), or io.StringIO for better performance",
                fixed_code='parts = []\nfor item in items:\n    parts.append(str(item))\nresult = "".join(parts)'
            ))

        # Using list where set/dict would be better
        if re.search(r'if\s+\w+\s+in\s+\w+_list', code):
            findings.append(Finding(
                id="list-membership-test",
                severity=Severity.LOW,
                category=Category.PERFORMANCE,
                title="Inefficient Membership Test",
                description="'in' operator on list is O(n), use set for O(1)",
                file=file_path,
                line_number=self._find_line(code, r'if\s+\w+\s+in\s+\w+_list'),
                code_snippet=self._extract_context(code, r'if\s+\w+\s+in'),
                suggestion="Convert list to set if used for membership testing",
                fixed_code='valid_ids = set(valid_ids_list)  # O(1) lookup\nif user_id in valid_ids:'
            ))

        # Database queries in loops (N+1 problem)
        db_patterns = [
            r'for\s+.*:\s*\n\s+.*\.execute\(',
            r'for\s+.*:\s*\n\s+.*\.query\(',
            r'for\s+.*:\s*\n\s+.*\.get\(',
        ]

        for pattern in db_patterns:
            if re.search(pattern, code):
                findings.append(Finding(
                    id="n-plus-one-query",
                    severity=Severity.HIGH,
                    category=Category.PERFORMANCE,
                    title="Potential N+1 Query Problem",
                    description="Database query inside loop - executes N queries instead of 1",
                    file=file_path,
                    line_number=self._find_line(code, pattern),
                    code_snippet=self._extract_context(code, pattern),
                    suggestion="Use batch query, JOIN, or eager loading to fetch all data at once",
                    fixed_code='# Bad:\nfor user in users:\n    posts = db.query(Post).filter(user_id=user.id)\n\n# Good:\nuser_ids = [u.id for u in users]\nposts = db.query(Post).filter(Post.user_id.in_(user_ids))'
                ))

        # Global variable lookups in tight loops
        if re.search(r'for\s+.*:\s*\n\s+.*global_\w+', code):
            findings.append(Finding(
                id="global-in-loop",
                severity=Severity.LOW,
                category=Category.PERFORMANCE,
                title="Global Variable Lookup in Loop",
                description="Global lookups are slower than local variables",
                file=file_path,
                line_number=self._find_line(code, r'for\s+.*:\s*\n\s+.*global_'),
                code_snippet=self._extract_context(code, 'global_'),
                suggestion="Store global in local variable before loop",
                fixed_code='local_var = global_var\nfor item in items:\n    process(item, local_var)'
            ))

        # Using time.sleep() in async code
        if 'async def' in code and 'time.sleep(' in code:
            findings.append(Finding(
                id="blocking-sleep-async",
                severity=Severity.HIGH,
                category=Category.PERFORMANCE,
                title="Blocking Sleep in Async Function",
                description="time.sleep() blocks the event loop",
                file=file_path,
                line_number=self._find_line(code, 'time.sleep'),
                code_snippet=self._extract_context(code, 'time.sleep'),
                suggestion="Use await asyncio.sleep() instead",
                fixed_code='await asyncio.sleep(1)  # Non-blocking',
                references=["asyncio documentation"]
            ))

        # Repeated function calls with same arguments
        findings.extend(self._check_repeated_calls(code, file_path))

        return findings

    def _analyze_javascript(self, code: str, file_path: str) -> List[Finding]:
        """Analyze JavaScript/TypeScript performance"""
        findings = []

        # DOM manipulation in loops
        dom_patterns = [
            (r'for\s*\([^)]+\)\s*{[^}]*innerHTML', "innerHTML in loop"),
            (r'for\s*\([^)]+\)\s*{[^}]*appendChild', "appendChild in loop"),
            (r'\.forEach\([^)]*innerHTML', "innerHTML in forEach"),
        ]

        for pattern, description in dom_patterns:
            if re.search(pattern, code, re.DOTALL):
                findings.append(Finding(
                    id="dom-manipulation-loop",
                    severity=Severity.MEDIUM,
                    category=Category.PERFORMANCE,
                    title="DOM Manipulation in Loop",
                    description=f"{description} - causes multiple reflows",
                    file=file_path,
                    line_number=self._find_line(code, pattern),
                    code_snippet=self._extract_context(code, pattern),
                    suggestion="Build HTML string or DocumentFragment first, then update DOM once",
                    fixed_code='const fragment = document.createDocumentFragment();\nitems.forEach(item => fragment.appendChild(createNode(item)));\ncontainer.appendChild(fragment);'
                ))

        # Synchronous AJAX/fetch in loop
        if re.search(r'for\s*\([^)]+\)\s*{[^}]*fetch\(', code):
            findings.append(Finding(
                id="sync-requests-loop",
                severity=Severity.HIGH,
                category=Category.PERFORMANCE,
                title="Synchronous Requests in Loop",
                description="Sequential network requests are slow",
                file=file_path,
                line_number=self._find_line(code, r'for.*fetch'),
                code_snippet=self._extract_context(code, 'fetch'),
                suggestion="Use Promise.all() for parallel requests",
                fixed_code='const promises = items.map(item => fetch(`/api/${item.id}`));\nconst results = await Promise.all(promises);'
            ))

        # Multiple getElementById calls
        if code.count('getElementById') > 3:
            findings.append(Finding(
                id="repeated-dom-query",
                severity=Severity.LOW,
                category=Category.PERFORMANCE,
                title="Repeated DOM Queries",
                description="Multiple getElementById calls for same element",
                file=file_path,
                line_number=self._find_line(code, 'getElementById'),
                code_snippet=self._extract_context(code, 'getElementById'),
                suggestion="Cache DOM references in variables"
            ))

        return findings

    def _check_repeated_calls(self, code: str, file_path: str) -> List[Finding]:
        """Check for repeated expensive function calls"""
        findings = []

        # Common expensive operations
        expensive_ops = ['len(', 'sorted(', 'list(', 're.compile(']

        for op in expensive_ops:
            matches = re.findall(f'{re.escape(op)}([^)]+)\)', code)
            if len(matches) > 2:
                # Check if same argument appears multiple times
                from collections import Counter
                counts = Counter(matches)
                for arg, count in counts.items():
                    if count > 2:
                        findings.append(Finding(
                            id=f"repeated-call-{op}-{hash(arg)}",
                            severity=Severity.LOW,
                            category=Category.PERFORMANCE,
                            title=f"Repeated {op.rstrip('(')}() Call",
                            description=f"{op}{arg}) called {count} times",
                            file=file_path,
                            line_number=self._find_line(code, f'{re.escape(op)}{re.escape(arg)}'),
                            code_snippet=f"{op}{arg})",
                            suggestion="Cache result in variable if value doesn't change"
                        ))

        return findings

    def _find_line(self, code: str, pattern: str) -> int:
        """Find line number of pattern"""
        for i, line in enumerate(code.splitlines(), 1):
            if re.search(pattern, line):
                return i
        return 1

    def _extract_context(self, code: str, pattern: str, lines: int = 3) -> str:
        """Extract code context around pattern"""
        code_lines = code.splitlines()
        for i, line in enumerate(code_lines):
            if re.search(pattern, line):
                start = max(0, i - lines)
                end = min(len(code_lines), i + lines + 1)
                return "\n".join(code_lines[start:end])
        return code_lines[0] if code_lines else ""
