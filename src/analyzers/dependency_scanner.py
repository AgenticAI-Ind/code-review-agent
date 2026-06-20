"""
Dependency Vulnerability Scanner
Scans project dependencies for known vulnerabilities.
"""

import subprocess
import json
from typing import List, Dict, Any, Optional
from pathlib import Path
from loguru import logger

from ..agent.code_reviewer import Finding, Severity, Category


class DependencyScanner:
    """
    Dependency vulnerability scanner.

    Uses:
    - pip-audit for Python packages
    - npm audit for JavaScript packages
    - Trivy for comprehensive scanning
    """

    def __init__(self):
        """Initialize dependency scanner"""
        self.tools_available = self._check_tools()
        logger.info(f"DependencyScanner initialized (tools: {self.tools_available})")

    def scan_python(self, requirements_file: str = "requirements.txt") -> List[Finding]:
        """
        Scan Python dependencies for vulnerabilities.

        Args:
            requirements_file: Path to requirements.txt

        Returns:
            List of vulnerability findings
        """
        findings = []

        if not Path(requirements_file).exists():
            logger.warning(f"Requirements file not found: {requirements_file}")
            return findings

        # Try pip-audit first
        if 'pip-audit' in self.tools_available:
            findings.extend(self._run_pip_audit(requirements_file))
        else:
            logger.info("pip-audit not available, install with: pip install pip-audit")

        return findings

    def scan_npm(self, package_json: str = "package.json") -> List[Finding]:
        """
        Scan npm dependencies for vulnerabilities.

        Args:
            package_json: Path to package.json

        Returns:
            List of vulnerability findings
        """
        findings = []

        if not Path(package_json).exists():
            logger.warning(f"Package.json not found: {package_json}")
            return findings

        if 'npm' in self.tools_available:
            findings.extend(self._run_npm_audit(package_json))

        return findings

    def scan_with_trivy(self, target: str) -> List[Finding]:
        """
        Scan with Trivy (comprehensive scanner).

        Args:
            target: File or directory to scan

        Returns:
            List of vulnerability findings
        """
        findings = []

        if 'trivy' not in self.tools_available:
            logger.info("Trivy not available, install from: https://github.com/aquasecurity/trivy")
            return findings

        findings.extend(self._run_trivy(target))

        return findings

    def _run_pip_audit(self, requirements_file: str) -> List[Finding]:
        """Run pip-audit on requirements file"""
        findings = []

        try:
            cmd = ['pip-audit', '-r', requirements_file, '--format', 'json']

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=60
            )

            if result.stdout:
                data = json.loads(result.stdout)
                vulnerabilities = data.get('vulnerabilities', [])

                for vuln in vulnerabilities:
                    package = vuln.get('name', 'unknown')
                    version = vuln.get('version', 'unknown')
                    vuln_id = vuln.get('id', 'UNKNOWN')
                    description = vuln.get('description', 'No description')
                    fixed_version = vuln.get('fix_versions', [])

                    findings.append(Finding(
                        id=f"dep-{vuln_id}",
                        severity=self._map_cvss_severity(vuln.get('cvss', 0)),
                        category=Category.SECURITY,
                        title=f"Vulnerable Dependency: {package}",
                        description=f"{description} (CVE: {vuln_id})",
                        file=requirements_file,
                        line_number=1,
                        code_snippet=f"{package}=={version}",
                        suggestion=f"Update to: {', '.join(fixed_version) if fixed_version else 'latest version'}",
                        references=[vuln_id],
                        confidence=0.95
                    ))

        except subprocess.TimeoutExpired:
            logger.error("pip-audit timeout")
        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse pip-audit output: {e}")
        except Exception as e:
            logger.error(f"pip-audit error: {e}")

        return findings

    def _run_npm_audit(self, package_json: str) -> List[Finding]:
        """Run npm audit"""
        findings = []

        try:
            # Run npm audit in the directory containing package.json
            directory = Path(package_json).parent

            cmd = ['npm', 'audit', '--json']

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                cwd=str(directory),
                timeout=60
            )

            if result.stdout:
                data = json.loads(result.stdout)
                vulnerabilities = data.get('vulnerabilities', {})

                for pkg_name, vuln_info in vulnerabilities.items():
                    severity = vuln_info.get('severity', 'moderate')
                    via = vuln_info.get('via', [])

                    for vuln in via:
                        if isinstance(vuln, dict):
                            findings.append(Finding(
                                id=f"npm-{vuln.get('url', 'unknown')}",
                                severity=self._map_npm_severity(severity),
                                category=Category.SECURITY,
                                title=f"Vulnerable npm Package: {pkg_name}",
                                description=vuln.get('title', 'Vulnerability detected'),
                                file=package_json,
                                line_number=1,
                                code_snippet=pkg_name,
                                suggestion=f"Update package or review npm audit output",
                                references=[vuln.get('url', '')],
                                confidence=0.9
                            ))

        except subprocess.TimeoutExpired:
            logger.error("npm audit timeout")
        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse npm audit output: {e}")
        except Exception as e:
            logger.error(f"npm audit error: {e}")

        return findings

    def _run_trivy(self, target: str) -> List[Finding]:
        """Run Trivy scanner"""
        findings = []

        try:
            cmd = [
                'trivy',
                'fs',
                '--format', 'json',
                '--severity', 'HIGH,CRITICAL',
                target
            ]

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=120
            )

            if result.stdout:
                data = json.loads(result.stdout)
                results = data.get('Results', [])

                for result_item in results:
                    vulnerabilities = result_item.get('Vulnerabilities', [])
                    target_file = result_item.get('Target', target)

                    for vuln in vulnerabilities:
                        vuln_id = vuln.get('VulnerabilityID', 'UNKNOWN')
                        pkg_name = vuln.get('PkgName', 'unknown')
                        severity = vuln.get('Severity', 'MEDIUM')

                        findings.append(Finding(
                            id=f"trivy-{vuln_id}",
                            severity=self._map_trivy_severity(severity),
                            category=Category.SECURITY,
                            title=f"Vulnerability: {vuln_id}",
                            description=vuln.get('Description', f"Vulnerability in {pkg_name}"),
                            file=target_file,
                            line_number=1,
                            code_snippet=f"{pkg_name} {vuln.get('InstalledVersion', '')}",
                            suggestion=f"Update to: {vuln.get('FixedVersion', 'latest')}",
                            references=[vuln_id],
                            confidence=0.95
                        ))

        except subprocess.TimeoutExpired:
            logger.error("Trivy timeout")
        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse Trivy output: {e}")
        except Exception as e:
            logger.error(f"Trivy error: {e}")

        return findings

    def _check_tools(self) -> List[str]:
        """Check which scanning tools are available"""
        available = []

        tools = {
            'pip-audit': ['pip-audit', '--version'],
            'npm': ['npm', '--version'],
            'trivy': ['trivy', '--version'],
        }

        for tool_name, cmd in tools.items():
            try:
                result = subprocess.run(
                    cmd,
                    capture_output=True,
                    timeout=5
                )
                if result.returncode == 0:
                    available.append(tool_name)
            except (FileNotFoundError, subprocess.TimeoutExpired):
                pass

        return available

    def _map_cvss_severity(self, cvss_score: float) -> Severity:
        """Map CVSS score to Severity"""
        if cvss_score >= 9.0:
            return Severity.CRITICAL
        elif cvss_score >= 7.0:
            return Severity.HIGH
        elif cvss_score >= 4.0:
            return Severity.MEDIUM
        else:
            return Severity.LOW

    def _map_npm_severity(self, npm_severity: str) -> Severity:
        """Map npm severity to Severity"""
        severity_map = {
            'critical': Severity.CRITICAL,
            'high': Severity.HIGH,
            'moderate': Severity.MEDIUM,
            'low': Severity.LOW,
            'info': Severity.INFO,
        }
        return severity_map.get(npm_severity.lower(), Severity.MEDIUM)

    def _map_trivy_severity(self, trivy_severity: str) -> Severity:
        """Map Trivy severity to Severity"""
        severity_map = {
            'CRITICAL': Severity.CRITICAL,
            'HIGH': Severity.HIGH,
            'MEDIUM': Severity.MEDIUM,
            'LOW': Severity.LOW,
            'UNKNOWN': Severity.INFO,
        }
        return severity_map.get(trivy_severity.upper(), Severity.MEDIUM)
