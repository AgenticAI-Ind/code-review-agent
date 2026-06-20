"""
Code Quality Analyzer
Analyzes code quality metrics, complexity, maintainability, and style issues.
"""

import ast
import re
from typing import List, Dict, Any, Set
from collections import defaultdict
from loguru import logger

from .code_reviewer import Finding, Severity, Category


class QualityAnalyzer:
    """
    Code quality analysis engine.

    Analyzes:
    - Cyclomatic complexity
    - Code duplication
    - Code smells
    - Documentation coverage
    - Naming conventions
    - Error handling
    """

    def __init__(self, complexity_threshold: int = 10):
        """
        Initialize quality analyzer.

        Args:
            complexity_threshold: Max acceptable cyclomatic complexity
        """
        self.complexity_threshold = complexity_threshold
        logger.info("QualityAnalyzer initialized")

    def analyze(self, code: str, language: str, file_path: str) -> List[Finding]:
        """
        Analyze code quality.

        Args:
            code: Source code to analyze
            language: Programming language
            file_path: File path for reporting

        Returns:
            List of quality findings
        """
        findings = []

        if language == "python":
            findings.extend(self._analyze_python(code, file_path))
        elif language in ["javascript", "typescript"]:
            findings.extend(self._analyze_javascript(code, file_path))

        logger.info(f"Quality analysis found {len(findings)} issues in {file_path}")
        return findings

    def _analyze_python(self, code: str, file_path: str) -> List[Finding]:
        """Analyze Python code quality"""
        findings = []

        try:
            tree = ast.parse(code)

            # Analyze functions
            for node in ast.walk(tree):
                if isinstance(node, ast.FunctionDef):
                    findings.extend(self._analyze_function(node, file_path, code))
                elif isinstance(node, ast.ClassDef):
                    findings.extend(self._analyze_class(node, file_path))

            # Check for code duplication
            findings.extend(self._check_duplication(code, file_path))

            # Check naming conventions
            findings.extend(self._check_naming(tree, file_path))

            # Check error handling
            findings.extend(self._check_error_handling(tree, file_path))

        except SyntaxError as e:
            logger.warning(f"Syntax error in {file_path}: {e}")

        return findings

    def _analyze_function(self, node: ast.FunctionDef, file_path: str, code: str) -> List[Finding]:
        """Analyze individual function"""
        findings = []

        # Calculate cyclomatic complexity
        complexity = self._calculate_complexity(node)

        if complexity > self.complexity_threshold:
            severity = Severity.MEDIUM if complexity < 20 else Severity.HIGH
            findings.append(Finding(
                id=f"complexity-{node.name}",
                severity=severity,
                category=Category.QUALITY,
                title=f"High Complexity: {node.name}()",
                description=f"Cyclomatic complexity is {complexity} (threshold: {self.complexity_threshold})",
                file=file_path,
                line_number=node.lineno,
                code_snippet=f"def {node.name}({self._get_args(node)}):",
                suggestion="Refactor into smaller functions, reduce conditional logic, or extract complex conditions",
                references=["Clean Code", "Code Complete"]
            ))

        # Check for missing docstrings
        if not ast.get_docstring(node) and not node.name.startswith('_'):
            findings.append(Finding(
                id=f"missing-docstring-{node.name}",
                severity=Severity.LOW,
                category=Category.QUALITY,
                title=f"Missing Docstring: {node.name}()",
                description="Public function lacks documentation",
                file=file_path,
                line_number=node.lineno,
                code_snippet=f"def {node.name}({self._get_args(node)}):",
                suggestion='Add docstring: """Brief description.\n\nArgs:\n    param: description\n\nReturns:\n    description\n"""'
            ))

        # Check function length
        func_lines = self._count_function_lines(node)
        if func_lines > 50:
            findings.append(Finding(
                id=f"long-function-{node.name}",
                severity=Severity.MEDIUM,
                category=Category.QUALITY,
                title=f"Long Function: {node.name}()",
                description=f"Function has {func_lines} lines (threshold: 50)",
                file=file_path,
                line_number=node.lineno,
                code_snippet=f"def {node.name}({self._get_args(node)}):",
                suggestion="Break into smaller, focused functions following Single Responsibility Principle"
            ))

        # Check parameter count
        arg_count = len(node.args.args)
        if arg_count > 5:
            findings.append(Finding(
                id=f"too-many-params-{node.name}",
                severity=Severity.LOW,
                category=Category.QUALITY,
                title=f"Too Many Parameters: {node.name}()",
                description=f"Function has {arg_count} parameters (threshold: 5)",
                file=file_path,
                line_number=node.lineno,
                code_snippet=f"def {node.name}({self._get_args(node)}):",
                suggestion="Consider using a parameter object, dataclass, or **kwargs"
            ))

        # Check for deeply nested code
        max_depth = self._calculate_nesting_depth(node)
        if max_depth > 4:
            findings.append(Finding(
                id=f"deep-nesting-{node.name}",
                severity=Severity.MEDIUM,
                category=Category.QUALITY,
                title=f"Deep Nesting: {node.name}()",
                description=f"Maximum nesting depth is {max_depth} (threshold: 4)",
                file=file_path,
                line_number=node.lineno,
                code_snippet=f"def {node.name}({self._get_args(node)}):",
                suggestion="Use early returns, extract nested logic to helper functions, or flatten conditionals"
            ))

        return findings

    def _analyze_class(self, node: ast.ClassDef, file_path: str) -> List[Finding]:
        """Analyze class structure"""
        findings = []

        # Check for missing docstring
        if not ast.get_docstring(node):
            findings.append(Finding(
                id=f"missing-class-docstring-{node.name}",
                severity=Severity.LOW,
                category=Category.QUALITY,
                title=f"Missing Class Docstring: {node.name}",
                description="Class lacks documentation",
                file=file_path,
                line_number=node.lineno,
                code_snippet=f"class {node.name}:",
                suggestion='Add class docstring describing purpose and usage'
            ))

        # Check class size (number of methods)
        methods = [n for n in node.body if isinstance(n, ast.FunctionDef)]
        if len(methods) > 20:
            findings.append(Finding(
                id=f"large-class-{node.name}",
                severity=Severity.MEDIUM,
                category=Category.QUALITY,
                title=f"Large Class: {node.name}",
                description=f"Class has {len(methods)} methods (threshold: 20)",
                file=file_path,
                line_number=node.lineno,
                code_snippet=f"class {node.name}:",
                suggestion="Consider splitting into smaller, more focused classes"
            ))

        return findings

    def _check_duplication(self, code: str, file_path: str) -> List[Finding]:
        """Check for code duplication"""
        findings = []
        lines = code.splitlines()

        # Simple duplicate line detection
        line_counts: Dict[str, List[int]] = defaultdict(list)

        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if len(stripped) > 30 and not stripped.startswith('#'):
                line_counts[stripped].append(i)

        for line, occurrences in line_counts.items():
            if len(occurrences) > 2:
                findings.append(Finding(
                    id=f"duplication-{occurrences[0]}",
                    severity=Severity.LOW,
                    category=Category.QUALITY,
                    title="Code Duplication Detected",
                    description=f"Line appears {len(occurrences)} times",
                    file=file_path,
                    line_number=occurrences[0],
                    code_snippet=line[:80],
                    suggestion="Extract to a variable, constant, or function"
                ))

        return findings

    def _check_naming(self, tree: ast.AST, file_path: str) -> List[Finding]:
        """Check naming conventions"""
        findings = []

        for node in ast.walk(tree):
            # Check function naming (should be snake_case)
            if isinstance(node, ast.FunctionDef):
                if not re.match(r'^[a-z_][a-z0-9_]*$', node.name) and not node.name.startswith('__'):
                    findings.append(Finding(
                        id=f"naming-function-{node.name}",
                        severity=Severity.LOW,
                        category=Category.STYLE,
                        title=f"Non-PEP8 Function Name: {node.name}",
                        description="Function names should be lowercase with underscores",
                        file=file_path,
                        line_number=node.lineno,
                        code_snippet=f"def {node.name}(...):",
                        suggestion=f"Rename to: {self._to_snake_case(node.name)}"
                    ))

            # Check class naming (should be PascalCase)
            elif isinstance(node, ast.ClassDef):
                if not re.match(r'^[A-Z][a-zA-Z0-9]*$', node.name):
                    findings.append(Finding(
                        id=f"naming-class-{node.name}",
                        severity=Severity.LOW,
                        category=Category.STYLE,
                        title=f"Non-PEP8 Class Name: {node.name}",
                        description="Class names should be PascalCase",
                        file=file_path,
                        line_number=node.lineno,
                        code_snippet=f"class {node.name}:",
                        suggestion=f"Rename to: {self._to_pascal_case(node.name)}"
                    ))

        return findings

    def _check_error_handling(self, tree: ast.AST, file_path: str) -> List[Finding]:
        """Check error handling patterns"""
        findings = []

        for node in ast.walk(tree):
            # Check for bare except
            if isinstance(node, ast.ExceptHandler):
                if node.type is None:
                    findings.append(Finding(
                        id=f"bare-except-{node.lineno}",
                        severity=Severity.MEDIUM,
                        category=Category.QUALITY,
                        title="Bare Except Clause",
                        description="Catching all exceptions masks errors",
                        file=file_path,
                        line_number=node.lineno,
                        code_snippet="except:",
                        suggestion="Catch specific exceptions: except (ValueError, TypeError):",
                        references=["PEP 8"]
                    ))

        return findings

    def _analyze_javascript(self, code: str, file_path: str) -> List[Finding]:
        """Analyze JavaScript/TypeScript quality"""
        findings = []

        # Check for var usage (should use let/const)
        if re.search(r'\bvar\s+\w+', code):
            findings.append(Finding(
                id="js-var-usage",
                severity=Severity.LOW,
                category=Category.QUALITY,
                title="Use of 'var' keyword",
                description="'var' has function scope, use 'let' or 'const'",
                file=file_path,
                line_number=self._find_line(code, r'\bvar\s+'),
                code_snippet=self._extract_context(code, r'\bvar\s+'),
                suggestion="Replace with 'const' (immutable) or 'let' (mutable)"
            ))

        # Check for console.log in production code
        console_matches = re.finditer(r'console\.log\(', code)
        for match in console_matches:
            findings.append(Finding(
                id=f"console-log-{match.start()}",
                severity=Severity.LOW,
                category=Category.QUALITY,
                title="Console.log in code",
                description="Debug statements should be removed",
                file=file_path,
                line_number=self._find_line(code, r'console\.log'),
                code_snippet=self._extract_context(code, r'console\.log'),
                suggestion="Remove or use proper logging library"
            ))

        return findings

    def _calculate_complexity(self, node: ast.FunctionDef) -> int:
        """Calculate cyclomatic complexity"""
        complexity = 1
        for child in ast.walk(node):
            if isinstance(child, (ast.If, ast.While, ast.For, ast.ExceptHandler)):
                complexity += 1
            elif isinstance(child, ast.BoolOp):
                complexity += len(child.values) - 1
            elif isinstance(child, (ast.And, ast.Or)):
                complexity += 1
        return complexity

    def _calculate_nesting_depth(self, node: ast.AST, depth: int = 0) -> int:
        """Calculate maximum nesting depth"""
        max_depth = depth

        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.If, ast.While, ast.For, ast.With)):
                child_depth = self._calculate_nesting_depth(child, depth + 1)
                max_depth = max(max_depth, child_depth)

        return max_depth

    def _count_function_lines(self, node: ast.FunctionDef) -> int:
        """Count lines in function body"""
        if not node.body:
            return 0

        first_line = node.body[0].lineno
        last_line = node.body[-1].lineno

        # Handle nested nodes
        for child in ast.walk(node):
            if hasattr(child, 'lineno'):
                last_line = max(last_line, child.lineno)

        return last_line - first_line + 1

    def _get_args(self, node: ast.FunctionDef) -> str:
        """Get function arguments as string"""
        args = [arg.arg for arg in node.args.args]
        return ", ".join(args)

    def _to_snake_case(self, name: str) -> str:
        """Convert to snake_case"""
        s1 = re.sub('(.)([A-Z][a-z]+)', r'\1_\2', name)
        return re.sub('([a-z0-9])([A-Z])', r'\1_\2', s1).lower()

    def _to_pascal_case(self, name: str) -> str:
        """Convert to PascalCase"""
        return ''.join(word.capitalize() for word in name.split('_'))

    def _find_line(self, code: str, pattern: str) -> int:
        """Find line number of pattern"""
        for i, line in enumerate(code.splitlines(), 1):
            if re.search(pattern, line):
                return i
        return 1

    def _extract_context(self, code: str, pattern: str, lines: int = 2) -> str:
        """Extract code context"""
        code_lines = code.splitlines()
        for i, line in enumerate(code_lines):
            if re.search(pattern, line):
                start = max(0, i - lines)
                end = min(len(code_lines), i + lines + 1)
                return "\n".join(code_lines[start:end])
        return code_lines[0] if code_lines else ""
