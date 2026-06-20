"""
Database Models and Connection
PostgreSQL database for review history storage.
"""

from typing import List, Dict, Any, Optional
from datetime import datetime
from loguru import logger

try:
    from sqlalchemy import create_engine, Column, Integer, String, DateTime, JSON, Float, Text
    from sqlalchemy.ext.declarative import declarative_base
    from sqlalchemy.orm import sessionmaker, Session
    SQLALCHEMY_AVAILABLE = True
except ImportError:
    SQLALCHEMY_AVAILABLE = False
    logger.warning("SQLAlchemy not installed - database features disabled")

if SQLALCHEMY_AVAILABLE:
    Base = declarative_base()

    class ReviewRecord(Base):
        """Review record in database"""
        __tablename__ = "reviews"

        id = Column(Integer, primary_key=True, autoincrement=True)
        repo = Column(String(255))
        pr_number = Column(Integer, nullable=True)
        file_path = Column(String(512))
        language = Column(String(50))
        score = Column(Integer)
        findings_count = Column(Integer)
        critical_count = Column(Integer)
        high_count = Column(Integer)
        medium_count = Column(Integer)
        low_count = Column(Integer)
        findings = Column(JSON)
        metrics = Column(JSON)
        created_at = Column(DateTime, default=datetime.utcnow)
        reviewer_version = Column(String(50))

    class FindingRecord(Base):
        """Individual finding record"""
        __tablename__ = "findings"

        id = Column(Integer, primary_key=True, autoincrement=True)
        review_id = Column(Integer)
        severity = Column(String(20))
        category = Column(String(50))
        title = Column(String(255))
        description = Column(Text)
        file = Column(String(512))
        line_number = Column(Integer)
        code_snippet = Column(Text)
        suggestion = Column(Text)
        fixed_code = Column(Text, nullable=True)
        confidence = Column(Float)
        created_at = Column(DateTime, default=datetime.utcnow)


class Database:
    """Database connection and operations"""

    def __init__(self, connection_string: str):
        """
        Initialize database connection.

        Args:
            connection_string: PostgreSQL connection string
        """
        if not SQLALCHEMY_AVAILABLE:
            logger.error("Cannot initialize database - SQLAlchemy not available")
            self.engine = None
            self.Session = None
            return

        self.engine = create_engine(connection_string)
        self.Session = sessionmaker(bind=self.engine)

        # Create tables if they don't exist
        Base.metadata.create_all(self.engine)

        logger.info("Database initialized")

    def save_review(self, review_data: Dict[str, Any]) -> Optional[int]:
        """
        Save review to database.

        Args:
            review_data: Review data dictionary

        Returns:
            Review ID if successful
        """
        if not self.Session:
            return None

        session = self.Session()

        try:
            review = ReviewRecord(**review_data)
            session.add(review)
            session.commit()

            review_id = review.id
            logger.info(f"Saved review: {review_id}")
            return review_id

        except Exception as e:
            session.rollback()
            logger.error(f"Failed to save review: {e}")
            return None

        finally:
            session.close()

    def get_review(self, review_id: int) -> Optional[Dict[str, Any]]:
        """Get review by ID"""
        if not self.Session:
            return None

        session = self.Session()

        try:
            review = session.query(ReviewRecord).filter_by(id=review_id).first()

            if review:
                return {
                    "id": review.id,
                    "repo": review.repo,
                    "pr_number": review.pr_number,
                    "file_path": review.file_path,
                    "score": review.score,
                    "findings": review.findings,
                    "created_at": review.created_at
                }

            return None

        except Exception as e:
            logger.error(f"Failed to get review: {e}")
            return None

        finally:
            session.close()

    def get_reviews_by_repo(self, repo: str, limit: int = 50) -> List[Dict[str, Any]]:
        """Get recent reviews for a repository"""
        if not self.Session:
            return []

        session = self.Session()

        try:
            reviews = (
                session.query(ReviewRecord)
                .filter_by(repo=repo)
                .order_by(ReviewRecord.created_at.desc())
                .limit(limit)
                .all()
            )

            return [
                {
                    "id": r.id,
                    "pr_number": r.pr_number,
                    "score": r.score,
                    "findings_count": r.findings_count,
                    "created_at": r.created_at
                }
                for r in reviews
            ]

        except Exception as e:
            logger.error(f"Failed to get reviews: {e}")
            return []

        finally:
            session.close()
