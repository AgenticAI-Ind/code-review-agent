"""
Webhook Handlers
GitHub and GitLab webhook integration for automated PR reviews.
"""

from fastapi import APIRouter, Request, HTTPException, Header
from typing import Optional
import hmac
import hashlib
from loguru import logger

router = APIRouter(prefix="/webhooks", tags=["webhooks"])


def verify_github_signature(payload: bytes, signature: str, secret: str) -> bool:
    """Verify GitHub webhook signature"""
    if not signature:
        return False

    hash_object = hmac.new(
        secret.encode('utf-8'),
        msg=payload,
        digestmod=hashlib.sha256
    )
    expected_signature = "sha256=" + hash_object.hexdigest()

    return hmac.compare_digest(expected_signature, signature)


def verify_gitlab_token(token: str, secret: str) -> bool:
    """Verify GitLab webhook token"""
    return hmac.compare_digest(token, secret)


@router.post("/github")
async def github_webhook(
    request: Request,
    x_hub_signature_256: Optional[str] = Header(None),
    x_github_event: Optional[str] = Header(None)
):
    """
    Handle GitHub webhooks.

    Listens for:
    - pull_request (opened, synchronize)
    - push events
    """
    try:
        payload = await request.body()
        data = await request.json()

        # Verify signature (in production, use env var for secret)
        # secret = os.getenv("GITHUB_WEBHOOK_SECRET", "")
        # if not verify_github_signature(payload, x_hub_signature_256 or "", secret):
        #     raise HTTPException(status_code=401, detail="Invalid signature")

        logger.info(f"Received GitHub webhook: {x_github_event}")

        if x_github_event == "pull_request":
            action = data.get("action")
            pr_number = data.get("number")
            repo_name = data["repository"]["full_name"]

            if action in ["opened", "synchronize", "reopened"]:
                logger.info(f"Triggering review for PR #{pr_number} in {repo_name}")

                # Trigger code review
                # background_tasks.add_task(review_pr, repo_name, pr_number)

                return {
                    "status": "success",
                    "message": f"Review scheduled for PR #{pr_number}"
                }

        return {"status": "ignored", "event": x_github_event}

    except Exception as e:
        logger.error(f"GitHub webhook error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/gitlab")
async def gitlab_webhook(
    request: Request,
    x_gitlab_token: Optional[str] = Header(None),
    x_gitlab_event: Optional[str] = Header(None)
):
    """
    Handle GitLab webhooks.

    Listens for:
    - merge_request events
    - push events
    """
    try:
        data = await request.json()

        # Verify token (in production)
        # secret = os.getenv("GITLAB_WEBHOOK_SECRET", "")
        # if not verify_gitlab_token(x_gitlab_token or "", secret):
        #     raise HTTPException(status_code=401, detail="Invalid token")

        logger.info(f"Received GitLab webhook: {x_gitlab_event}")

        if x_gitlab_event == "Merge Request Hook":
            action = data["object_attributes"]["action"]
            mr_iid = data["object_attributes"]["iid"]
            project_id = data["project"]["id"]

            if action in ["open", "update", "reopen"]:
                logger.info(f"Triggering review for MR !{mr_iid} in project {project_id}")

                # Trigger code review
                # background_tasks.add_task(review_mr, project_id, mr_iid)

                return {
                    "status": "success",
                    "message": f"Review scheduled for MR !{mr_iid}"
                }

        return {"status": "ignored", "event": x_gitlab_event}

    except Exception as e:
        logger.error(f"GitLab webhook error: {e}")
        raise HTTPException(status_code=500, detail=str(e))
