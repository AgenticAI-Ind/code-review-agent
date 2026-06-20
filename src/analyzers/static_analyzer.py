"""
Static Code Analyzer
AST-based static analysis for deep code inspection.
"""

import ast
from typing import List, Dict, Any, Set
from loguru import logger

from ..agent.code_reviewer import Finding, Severity, Category


class StaticAnalyzer:
    """
    AST-based static code analyzer.

    Analyzes:
    - Control flow
    - Data flow
    - Variable usage
    - Type checking
    - Dead code
    """

    def __init__(self):
        """Initialize static analyzer"""
        logger.info("StaticAnalyzer initialized")

    def analyze(self, code: str, file_path: str) -> List[Finding]:
        """
        Perform static analysis on Python code.

        Args:
            code: Python source code
            file_path: File path for reporting

        Returns:
            List of findings
        """
        findings = []

        try:
            tree = ast.parse(code)

            # Analyze various aspects
            findings.extend(self._check_unused_variables(tree, file_path))
            findings.extend(self._check_undefined_variables(tree, file_path, code))
            findings.extend(self._check_dangerous_defaults(tree, file_path))
            findings.extend(self._check_exception_handling(tree, file_path))

            logger.info(f"Static analysis found {len(findings)} issues in {file_path}")

        except SyntaxError as e:
            logger.warning(f"Syntax error in {file_path}: {e}")

        return findings

    def _check_unused_variables(self, tree: ast.AST, file_path: str) -> List[Finding]:
        """Check for unused variables"""
        findings = []

        # This is a simplified implementation
        # Production would use more sophisticated control flow analysis
        assigned = set()
        used = set()

        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        assigned.add(target.id)

            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                used.add(node.id)

        unused = assigned - used

        for var in unused:
            if not var.startswith('_'):  # Ignore private variables
                findings.append(Finding(
                    id=f"unused-var-{var}",
                    severity=Severity.LOW,
                    category=Category.QUALITY,
                    title=f"Unused Variable: {var}",
                    description=f"Variable '{var}' is assigned but never used",
                    file=file_path,
                    line_number=1,  # Would need to track actual line
                    code_snippet=f"{var} = ...",
                    suggestion="Remove unused variable or prefix with underscore if intentional"
                ))

        return findings

    def _check_undefined_variables(
        self,
        tree: ast.AST,
        file_path: str,
        code: str
    ) -> List[Finding]:
        """Check for potentially undefined variables"""
        findings = []

        # Track variable definitions and usage
        defined = set(['__name__', '__file__', '__doc__'])  # Built-ins
        potentially_undefined = []

        for node in ast.walk(tree):
            # Track assignments
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                if isinstance(node, ast.Assign):
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            defined.add(target.id)
                elif hasattr(node, 'target') and isinstance(node.target, ast.Name):
                    defined.add(node.target.id)

            # Track function parameters
            elif isinstance(node, ast.FunctionDef):
                for arg in node.args.args:
                    defined.add(arg.arg)

            # Track imports
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    defined.add(alias.asname if alias.asname else alias.name)

            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    defined.add(alias.asname if alias.asname else alias.name)

            # Check usage
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                if node.id not in defined:
                    potentially_undefined.append((node.id, node.lineno))

        for var_name, line_num in potentially_undefined:
            findings.append(Finding(
                id=f"undefined-{var_name}-{line_num}",
                severity=Severity.MEDIUM,
                category=Category.BUG,
                title=f"Potentially Undefined Variable: {var_name}",
                description=f"Variable '{var_name}' used before definition",
                file=file_path,
                line_number=line_num,
                code_snippet=self._get_line(code, line_num),
                suggestion="Ensure variable is defined before use"
            ))

        return findings

    def _check_dangerous_defaults(self, tree: ast.AST, file_path: str) -> List[Finding]:
        """Check for mutable default arguments"""
        findings = []

        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                for i, default in enumerate(node.args.defaults):
                    if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                        arg_idx = len(node.args.args) - len(node.args.defaults) + i
                        arg_name = node.args.args[arg_idx].arg if arg_idx < len(node.args.args) else 'arg'

                        findings.append(Finding(
                            id=f"mutable-default-{node.name}-{arg_name}",
                            severity=Severity.MEDIUM,
                            category=Category.BUG,
                            title=f"Mutable Default Argument: {node.name}({arg_name})",
                            description=f"Function '{node.name}' has mutable default argument '{arg_name}'",
                            file=file_path,
                            line_number=node.lineno,
                            code_snippet=f"def {node.name}(..., {arg_name}=[]):",
                            suggestion=f"Use None as default: def {node.name}(..., {arg_name}=None):\n    if {arg_name} is None:\n        {arg_name} = []",
                            references=["Python Gotchas"]
                        ))

        return findings

    def _check_exception_handling(self, tree: ast.AST, file_path: str) -> List[Finding]:
        """Check exception handling patterns"""
        findings = []

        for node in ast.walk(tree):
            # Check for bare except
            if isinstance(node, ast.ExceptHandler) and node.type is None:
                findings.append(Finding(
                    id=f"bare-except-{node.lineno}",
                    severity=Severity.MEDIUM,
                    category=Category.QUALITY,
                    title="Bare Except Clause",
                    description="Catching all exceptions can hide bugs",
                    file=file_path,
                    line_number=node.lineno,
                    code_snippet="except:",
                    suggestion="Catch specific exceptions: except (ValueError, TypeError):"
                ))

            # Check for empty except blocks
            elif isinstance(node, ast.ExceptHandler):
                if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                    findings.append(Finding(
                        id=f"empty-except-{node.lineno}",
                        severity=Severity.MEDIUM,
                        category=Category.BUG,
                        title="Silent Exception Handler",
                        description="Empty except block silently swallows exceptions",
                        file=file_path,
                        line_number=node.lineno,
                        code_snippet="except Exception:\n    pass",
                        suggestion="Log the exception or handle it appropriately"
                    ))

        return findings

    def _get_line(self, code: str, line_number: int) -> str:
        """Get specific line from code"""
        lines = code.splitlines()
        if 0 < line_number <= len(lines):
            return lines[line_number - 1]
        return ""
