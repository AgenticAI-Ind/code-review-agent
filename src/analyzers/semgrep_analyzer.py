"""
Semgrep Integration
Static analysis using Semgrep pattern matching.
"""

import subprocess
import json
from typing import List, Dict, Any, Optional
from pathlib import Path
from loguru import logger

from ..agent.code_reviewer import Finding, Severity, Category


class SemgrepAnalyzer:
    """
    Semgrep-based static analysis.

    Uses Semgrep rules for:
    - Security vulnerabilities
    - Code quality issues
    - Best practices
    - Custom rules
    """

    def __init__(self, custom_rules_dir: Optional[str] = None):
        """
        Initialize Semgrep analyzer.

        Args:
            custom_rules_dir: Directory with custom Semgrep rules
        """
        self.custom_rules_dir = custom_rules_dir
        self._check_semgrep_installed()
        logger.info("SemgrepAnalyzer initialized")

    def analyze(
        self,
        file_path: str,
        rulesets: Optional[List[str]] = None
    ) -> List[Finding]:
        """
        Analyze file with Semgrep.

        Args:
            file_path: Path to file to analyze
            rulesets: List of Semgrep rulesets (e.g., ['security', 'python'])

        Returns:
            List of findings from Semgrep
        """
        if not Path(file_path).exists():
            logger.error(f"File not found: {file_path}")
            return []

        rulesets = rulesets or ['auto']
        findings = []

        try:
            # Run Semgrep
            results = self._run_semgrep(file_path, rulesets)

            # Convert Semgrep results to Finding objects
            for result in results:
                findings.append(self._convert_to_finding(result, file_path))

            logger.info(f"Semgrep found {len(findings)} issues in {file_path}")

        except Exception as e:
            logger.error(f"Semgrep analysis failed: {e}")

        return findings

    def analyze_directory(
        self,
        directory: str,
        rulesets: Optional[List[str]] = None
    ) -> List[Finding]:
        """
        Analyze entire directory with Semgrep.

        Args:
            directory: Directory to analyze
            rulesets: Semgrep rulesets to use

        Returns:
            List of all findings
        """
        rulesets = rulesets or ['auto']
        findings = []

        try:
            results = self._run_semgrep(directory, rulesets)

            for result in results:
                file_path = result.get('path', 'unknown')
                findings.append(self._convert_to_finding(result, file_path))

            logger.info(f"Semgrep found {len(findings)} issues in {directory}")

        except Exception as e:
            logger.error(f"Semgrep directory analysis failed: {e}")

        return findings

    def _run_semgrep(
        self,
        target: str,
        rulesets: List[str]
    ) -> List[Dict[str, Any]]:
        """Run Semgrep command and return results"""
        cmd = [
            'semgrep',
            '--json',
            '--quiet',
        ]

        # Add rulesets
        for ruleset in rulesets:
            if ruleset == 'auto':
                cmd.append('--config=auto')
            else:
                cmd.append(f'--config={ruleset}')

        # Add custom rules if specified
        if self.custom_rules_dir and Path(self.custom_rules_dir).exists():
            cmd.append(f'--config={self.custom_rules_dir}')

        cmd.append(target)

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=300  # 5 minute timeout
            )

            if result.returncode not in [0, 1]:  # 0 = no findings, 1 = findings
                logger.warning(f"Semgrep exited with code {result.returncode}")

            # Parse JSON output
            if result.stdout:
                data = json.loads(result.stdout)
                return data.get('results', [])

        except subprocess.TimeoutExpired:
            logger.error("Semgrep timeout")
        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse Semgrep output: {e}")
        except Exception as e:
            logger.error(f"Semgrep execution error: {e}")

        return []

    def _convert_to_finding(
        self,
        semgrep_result: Dict[str, Any],
        file_path: str
    ) -> Finding:
        """Convert Semgrep result to Finding object"""
        # Extract Semgrep fields
        check_id = semgrep_result.get('check_id', 'unknown')
        message = semgrep_result.get('extra', {}).get('message', '')
        severity = semgrep_result.get('extra', {}).get('severity', 'WARNING')
        line = semgrep_result.get('start', {}).get('line', 1)
        code = semgrep_result.get('extra', {}).get('lines', '')

        # Map Semgrep severity to our Severity enum
        severity_map = {
            'ERROR': Severity.HIGH,
            'WARNING': Severity.MEDIUM,
            'INFO': Severity.LOW,
        }
        our_severity = severity_map.get(severity.upper(), Severity.MEDIUM)

        # Determine category from check_id
        category = Category.SECURITY
        if 'security' in check_id.lower():
            category = Category.SECURITY
        elif 'performance' in check_id.lower():
            category = Category.PERFORMANCE
        elif 'best-practice' in check_id.lower():
            category = Category.BEST_PRACTICE
        else:
            category = Category.QUALITY

        # Extract metadata
        metadata = semgrep_result.get('extra', {}).get('metadata', {})
        references = []
        if 'cwe' in metadata:
            references.append(f"CWE-{metadata['cwe']}")
        if 'owasp' in metadata:
            references.append(f"OWASP {metadata['owasp']}")

        return Finding(
            id=f"semgrep-{check_id}",
            severity=our_severity,
            category=category,
            title=check_id.replace('_', ' ').title(),
            description=message,
            file=file_path,
            line_number=line,
            code_snippet=code,
            suggestion=metadata.get('fix', 'Review and fix manually'),
            references=references,
            confidence=0.9  # Semgrep has high confidence
        )

    def _check_semgrep_installed(self) -> bool:
        """Check if Semgrep is installed"""
        try:
            result = subprocess.run(
                ['semgrep', '--version'],
                capture_output=True,
                timeout=5
            )
            if result.returncode == 0:
                logger.info("Semgrep is available")
                return True
        except FileNotFoundError:
            logger.warning("Semgrep not found - install with: pip install semgrep")
        except Exception as e:
            logger.warning(f"Semgrep check failed: {e}")

        return False
