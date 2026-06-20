"""
GitHub Integration
Interact with GitHub API for PR reviews and comments.
"""

from typing import List, Dict, Any, Optional
import os
from loguru import logger

try:
    from github import Github, GithubException
    PYGITHUB_AVAILABLE = True
except ImportError:
    PYGITHUB_AVAILABLE = False
    logger.warning("PyGithub not installed - install with: pip install PyGithub")

from ..agent import Finding, ReviewResult


class GitHubIntegration:
    """
    GitHub API integration for automated code reviews.

    Features:
    - Fetch PR diff
    - Post review comments
    - Approve/request changes
    - Update review status
    """

    def __init__(self, token: Optional[str] = None):
        """
        Initialize GitHub integration.

        Args:
            token: GitHub personal access token
        """
        self.token = token or os.getenv("GITHUB_TOKEN")

        if PYGITHUB_AVAILABLE and self.token:
            self.client = Github(self.token)
            logger.info("GitHub integration initialized")
        else:
            self.client = None
            if not PYGITHUB_AVAILABLE:
                logger.warning("PyGithub not available")
            elif not self.token:
                logger.warning("GitHub token not provided")

    def get_pull_request(self, repo_name: str, pr_number: int) -> Optional[Any]:
        """Get pull request object"""
        if not self.client:
            return None

        try:
            repo = self.client.get_repo(repo_name)
            pr = repo.get_pull(pr_number)
            return pr
        except Exception as e:
            logger.error(f"Failed to get PR: {e}")
            return None

    def get_pr_diff(self, repo_name: str, pr_number: int) -> Optional[str]:
        """Get PR diff content"""
        pr = self.get_pull_request(repo_name, pr_number)

        if not pr:
            return None

        try:
            # Get list of files changed
            files = pr.get_files()
            diff_content = []

            for file in files:
                if file.patch:
                    diff_content.append(f"File: {file.filename}\n{file.patch}")

            return "\n\n".join(diff_content)

        except Exception as e:
            logger.error(f"Failed to get PR diff: {e}")
            return None

    def post_review(
        self,
        repo_name: str,
        pr_number: int,
        findings: List[Finding],
        approve: bool = False
    ) -> bool:
        """
        Post code review with findings as comments.

        Args:
            repo_name: Repository full name (owner/repo)
            pr_number: Pull request number
            findings: List of review findings
            approve: Whether to approve PR if no critical issues

        Returns:
            True if successful
        """
        pr = self.get_pull_request(repo_name, pr_number)

        if not pr:
            return False

        try:
            # Prepare review comments
            comments = []

            for finding in findings:
                if finding.severity.value in ['critical', 'high', 'medium']:
                    comment = {
                        'path': finding.file,
                        'line': finding.line_number,
                        'body': self._format_comment(finding)
                    }
                    comments.append(comment)

            # Determine review event
            critical_count = sum(1 for f in findings if f.severity.value == 'critical')
            high_count = sum(1 for f in findings if f.severity.value == 'high')

            if critical_count > 0 or high_count > 2:
                event = "REQUEST_CHANGES"
                body = f"🚨 Found {critical_count} critical and {high_count} high severity issues."
            elif approve and len(findings) == 0:
                event = "APPROVE"
                body = "✅ Code review passed! No issues found."
            else:
                event = "COMMENT"
                body = f"Found {len(findings)} issue(s) for review."

            # Create review
            pr.create_review(
                body=body,
                event=event,
                comments=comments if comments else None
            )

            logger.info(f"Posted review for PR #{pr_number}: {event}")
            return True

        except Exception as e:
            logger.error(f"Failed to post review: {e}")
            return False

    def post_comment(self, repo_name: str, pr_number: int, comment: str) -> bool:
        """Post a general comment on PR"""
        pr = self.get_pull_request(repo_name, pr_number)

        if not pr:
            return False

        try:
            pr.create_issue_comment(comment)
            logger.info(f"Posted comment on PR #{pr_number}")
            return True

        except Exception as e:
            logger.error(f"Failed to post comment: {e}")
            return False

    def _format_comment(self, finding: Finding) -> str:
        """Format finding as GitHub comment"""
        severity_emoji = {
            'critical': '🚨',
            'high': '⚠️',
            'medium': '⚡',
            'low': 'ℹ️'
        }

        emoji = severity_emoji.get(finding.severity.value, '📝')

        comment = f"{emoji} **{finding.title}**\n\n"
        comment += f"**Severity:** {finding.severity.value.upper()}\n\n"
        comment += f"{finding.description}\n\n"

        if finding.suggestion:
            comment += f"**Suggestion:** {finding.suggestion}\n\n"

        if finding.fixed_code:
            comment += f"**Fixed code:**\n```python\n{finding.fixed_code}\n```\n\n"

        if finding.references:
            comment += f"**References:** {', '.join(finding.references)}\n"

        return comment
