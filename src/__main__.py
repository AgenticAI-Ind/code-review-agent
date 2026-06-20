"""
Command-line interface for Code Review Agent
"""

import sys
import argparse
from pathlib import Path
from loguru import logger

from .agent import CodeReviewer


def setup_logging(verbose: bool = False):
    """Setup logging configuration"""
    logger.remove()
    level = "DEBUG" if verbose else "INFO"
    logger.add(sys.stderr, level=level)


def review_file(args):
    """Review a single file"""
    file_path = Path(args.file)

    if not file_path.exists():
        logger.error(f"File not found: {file_path}")
        return 1

    # Read file
    with open(file_path) as f:
        code = f.read()

    # Determine language from extension
    language_map = {
        '.py': 'python',
        '.js': 'javascript',
        '.ts': 'typescript',
        '.java': 'java',
        '.go': 'go',
        '.rs': 'rust',
    }
    language = language_map.get(file_path.suffix, 'python')

    # Review code
    logger.info(f"Reviewing {file_path} ({language})")
    reviewer = CodeReviewer()

    result = reviewer.review(
        code=code,
        language=language,
        file_path=str(file_path)
    )

    # Print results
    print("\n" + "=" * 80)
    print(f"REVIEW: {file_path}")
    print("=" * 80)
    print(f"\nScore: {result.score}/100")
    print(f"\n{result.summary}\n")

    if result.findings:
        print(f"\nFindings ({len(result.findings)}):")
        print("-" * 80)

        for i, finding in enumerate(result.findings, 1):
            print(f"\n{i}. [{finding.severity.value.upper()}] {finding.title}")
            print(f"   File: {finding.file}:{finding.line_number}")
            print(f"   {finding.description}")
            if finding.suggestion:
                print(f"   💡 {finding.suggestion}")

    print("\n" + "=" * 80)

    # Return exit code based on findings
    critical_count = sum(1 for f in result.findings if f.severity.value == 'critical')
    return 1 if critical_count > 0 else 0


def review_pr(args):
    """Review a pull request"""
    logger.info(f"Reviewing PR #{args.pr_number} in {args.repo}")
    print("PR review functionality requires GitHub token")
    print("Set GITHUB_TOKEN environment variable")
    return 0


def security_scan(args):
    """Run security scan"""
    logger.info(f"Security scanning: {args.target}")

    from .analyzers import DependencyScanner

    scanner = DependencyScanner()

    if args.target.endswith('requirements.txt'):
        findings = scanner.scan_python(args.target)
    elif args.target.endswith('package.json'):
        findings = scanner.scan_npm(args.target)
    else:
        findings = scanner.scan_with_trivy(args.target)

    print(f"\nSecurity Scan Results: {len(findings)} vulnerabilities found\n")

    for finding in findings:
        print(f"[{finding.severity.value.upper()}] {finding.title}")
        print(f"  {finding.description}")
        print(f"  Suggestion: {finding.suggestion}\n")

    return 1 if findings else 0


def main():
    """Main CLI entry point"""
    parser = argparse.ArgumentParser(
        description="Code Review & Security Agent",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )

    parser.add_argument('-v', '--verbose', action='store_true', help='Verbose output')

    subparsers = parser.add_subparsers(dest='command', help='Command to run')

    # Review file command
    review_parser = subparsers.add_parser('review', help='Review a file')
    review_parser.add_argument('file', help='File to review')
    review_parser.set_defaults(func=review_file)

    # Review PR command
    pr_parser = subparsers.add_parser('review-pr', help='Review pull request')
    pr_parser.add_argument('--repo', required=True, help='Repository (owner/repo)')
    pr_parser.add_argument('--pr', dest='pr_number', type=int, required=True, help='PR number')
    pr_parser.set_defaults(func=review_pr)

    # Security scan command
    scan_parser = subparsers.add_parser('security-scan', help='Security scan')
    scan_parser.add_argument('target', help='Target file or directory')
    scan_parser.set_defaults(func=security_scan)

    args = parser.parse_args()

    setup_logging(args.verbose)

    if not args.command:
        parser.print_help()
        return 1

    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
