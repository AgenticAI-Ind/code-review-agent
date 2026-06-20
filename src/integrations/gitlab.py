"""
GitLab Integration
Interact with GitLab API for MR reviews and comments.
"""

from typing import List, Dict, Any, Optional
import os
from loguru import logger

try:
    import gitlab
    GITLAB_AVAILABLE = True
except ImportError:
    GITLAB_AVAILABLE = False
    logger.warning("python-gitlab not installed - install with: pip install python-gitlab")

from ..agent import Finding


class GitLabIntegration:
    """
    GitLab API integration for automated code reviews.

    Features:
    - Fetch MR diff
    - Post review comments
    - Approve/reject MR
    - Update MR status
    """

    def __init__(self, token: Optional[str] = None, url: str = "https://gitlab.com"):
        """
        Initialize GitLab integration.

        Args:
            token: GitLab personal access token
            url: GitLab instance URL
        """
        self.token = token or os.getenv("GITLAB_TOKEN")
        self.url = url

        if GITLAB_AVAILABLE and self.token:
            self.client = gitlab.Gitlab(self.url, private_token=self.token)
            try:
                self.client.auth()
                logger.info("GitLab integration initialized")
            except Exception as e:
                logger.error(f"GitLab authentication failed: {e}")
                self.client = None
        else:
            self.client = None
            if not GITLAB_AVAILABLE:
                logger.warning("python-gitlab not available")
            elif not self.token:
                logger.warning("GitLab token not provided")

    def get_merge_request(self, project_id: int, mr_iid: int):
        """Get merge request object"""
        if not self.client:
            return None

        try:
            project = self.client.projects.get(project_id)
            mr = project.mergerequests.get(mr_iid)
            return mr
        except Exception as e:
            logger.error(f"Failed to get MR: {e}")
            return None

    def get_mr_diff(self, project_id: int, mr_iid: int) -> Optional[str]:
        """Get MR diff content"""
        mr = self.get_merge_request(project_id, mr_iid)

        if not mr:
            return None

        try:
            changes = mr.changes()
            diff_content = []

            for change in changes.get('changes', []):
                diff_content.append(f"File: {change['new_path']}\n{change['diff']}")

            return "\n\n".join(diff_content)

        except Exception as e:
            logger.error(f"Failed to get MR diff: {e}")
            return None

    def post_review(
        self,
        project_id: int,
        mr_iid: int,
        findings: List[Finding]
    ) -> bool:
        """
        Post code review with findings.

        Args:
            project_id: GitLab project ID
            mr_iid: Merge request IID
            findings: List of review findings

        Returns:
            True if successful
        """
        mr = self.get_merge_request(project_id, mr_iid)

        if not mr:
            return False

        try:
            # Post findings as MR notes
            for finding in findings:
                if finding.severity.value in ['critical', 'high', 'medium']:
                    comment = self._format_comment(finding)

                    # Create discussion on specific line if possible
                    mr.notes.create({
                        'body': comment
                    })

            logger.info(f"Posted review for MR !{mr_iid}")
            return True

        except Exception as e:
            logger.error(f"Failed to post review: {e}")
            return False

    def _format_comment(self, finding: Finding) -> str:
        """Format finding as GitLab comment"""
        severity_emoji = {
            'critical': '🚨',
            'high': '⚠️',
            'medium': '⚡',
            'low': 'ℹ️'
        }

        emoji = severity_emoji.get(finding.severity.value, '📝')

        comment = f"{emoji} **{finding.title}**\n\n"
        comment += f"**Severity:** {finding.severity.value.upper()}\n"
        comment += f"**File:** {finding.file}:{finding.line_number}\n\n"
        comment += f"{finding.description}\n\n"

        if finding.suggestion:
            comment += f"💡 **Suggestion:** {finding.suggestion}\n"

        return comment
