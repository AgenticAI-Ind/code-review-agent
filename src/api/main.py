"""
FastAPI Main Application
REST API for code review agent.
"""

from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Optional, Dict, Any
from loguru import logger

from ..agent import CodeReviewer, Finding, ReviewResult

# Initialize FastAPI app
app = FastAPI(
    title="Code Review & Security Agent API",
    description="AI-powered code review, security scanning, and quality analysis",
    version="1.0.0"
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize code reviewer
reviewer = CodeReviewer()


# Request/Response Models
class CodeReviewRequest(BaseModel):
    code: str
    language: str = "python"
    context: Optional[str] = None
    rules: Optional[List[str]] = None


class PRReviewRequest(BaseModel):
    repo: str
    pr_number: int
    comment_inline: bool = True
    severity_threshold: str = "medium"


class SecurityScanRequest(BaseModel):
    repo: str
    branch: str = "main"
    scan_dependencies: bool = True


class ReviewResponse(BaseModel):
    success: bool
    score: int
    summary: str
    findings: List[Dict[str, Any]]
    metrics: Dict[str, Any]


# API Routes
@app.get("/")
async def root():
    """API root endpoint"""
    return {
        "message": "Code Review & Security Agent API",
        "version": "1.0.0",
        "endpoints": {
            "review_code": "/api/v1/review/code",
            "review_pr": "/api/v1/review/pr",
            "security_scan": "/api/v1/security/scan",
            "health": "/health"
        }
    }


@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {"status": "healthy", "version": "1.0.0"}


@app.post("/api/v1/review/code", response_model=ReviewResponse)
async def review_code(request: CodeReviewRequest):
    """
    Review code snippet.

    Args:
        request: Code review request with code, language, and context

    Returns:
        Review results with findings and score
    """
    try:
        logger.info(f"Reviewing {request.language} code snippet")

        # Perform review
        result = reviewer.review(
            code=request.code,
            language=request.language,
            context=request.context
        )

        # Convert findings to dict
        findings_dict = [f.to_dict() for f in result.findings]

        return ReviewResponse(
            success=True,
            score=result.score,
            summary=result.summary,
            findings=findings_dict,
            metrics=result.metrics
        )

    except Exception as e:
        logger.error(f"Code review failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/v1/review/pr")
async def review_pull_request(request: PRReviewRequest, background_tasks: BackgroundTasks):
    """
    Review GitHub/GitLab pull request.

    Args:
        request: PR review request with repo and PR number

    Returns:
        Review status and summary
    """
    try:
        logger.info(f"Reviewing PR #{request.pr_number} in {request.repo}")

        # This would integrate with GitHub/GitLab API
        # Placeholder implementation
        return {
            "success": True,
            "message": f"Review scheduled for PR #{request.pr_number}",
            "repo": request.repo,
            "pr_number": request.pr_number
        }

    except Exception as e:
        logger.error(f"PR review failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/v1/security/scan")
async def security_scan(request: SecurityScanRequest):
    """
    Perform security scan on repository.

    Args:
        request: Security scan request

    Returns:
        Security scan results
    """
    try:
        logger.info(f"Security scan for {request.repo}:{request.branch}")

        # Placeholder implementation
        return {
            "success": True,
            "message": "Security scan completed",
            "vulnerabilities_found": 0,
            "scan_time": "2023-01-01T00:00:00Z"
        }

    except Exception as e:
        logger.error(f"Security scan failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/stats")
async def get_stats():
    """Get API usage statistics"""
    return {
        "total_reviews": 0,
        "total_findings": 0,
        "average_score": 85
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000, reload=True)
