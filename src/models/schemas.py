"""
Pydantic Schemas
Data validation and serialization schemas.
"""

from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any
from datetime import datetime
from enum import Enum


class SeverityEnum(str, Enum):
    """Severity levels"""
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


class CategoryEnum(str, Enum):
    """Finding categories"""
    security = "security"
    quality = "quality"
    performance = "performance"
    best_practice = "best_practice"
    bug = "bug"
    style = "style"


class FindingSchema(BaseModel):
    """Finding data schema"""
    id: str
    severity: SeverityEnum
    category: CategoryEnum
    title: str
    description: str
    file: str
    line_number: int
    code_snippet: str
    suggestion: str
    fixed_code: Optional[str] = None
    references: List[str] = []
    confidence: float = 1.0

    class Config:
        use_enum_values = True


class ReviewSchema(BaseModel):
    """Review result schema"""
    score: int = Field(..., ge=0, le=100)
    summary: str
    findings: List[FindingSchema]
    metrics: Dict[str, Any]
    created_at: datetime = Field(default_factory=datetime.utcnow)

    class Config:
        use_enum_values = True


class CodeReviewRequestSchema(BaseModel):
    """Code review request schema"""
    code: str
    language: str = "python"
    context: Optional[str] = None
    file_path: str = "unknown.py"


class PRReviewRequestSchema(BaseModel):
    """PR review request schema"""
    repo: str
    pr_number: int
    comment_inline: bool = True
    severity_threshold: SeverityEnum = SeverityEnum.medium
    post_status: bool = True


class SecurityScanRequestSchema(BaseModel):
    """Security scan request schema"""
    target: str
    scan_type: str = "full"  # full, dependencies, secrets
    rulesets: List[str] = ["security"]
