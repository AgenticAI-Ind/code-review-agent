"""
Tests for CodeReviewer
"""

import pytest
from src.agent import CodeReviewer, Severity, Category


def test_code_reviewer_initialization():
    """Test CodeReviewer initializes correctly"""
    reviewer = CodeReviewer()
    assert reviewer is not None
    assert reviewer.model_name == "codellama:13b"


def test_sql_injection_detection():
    """Test SQL injection vulnerability detection"""
    reviewer = CodeReviewer()

    vulnerable_code = """
def get_user(user_id):
    query = f"SELECT * FROM users WHERE id = {user_id}"
    return db.execute(query)
"""

    result = reviewer.review(code=vulnerable_code, language="python")

    # Should detect SQL injection
    sql_findings = [f for f in result.findings if 'sql' in f.id.lower()]
    assert len(sql_findings) > 0
    assert any(f.severity == Severity.CRITICAL for f in sql_findings)


def test_hardcoded_secret_detection():
    """Test hardcoded secret detection"""
    reviewer = CodeReviewer()

    vulnerable_code = """
api_key = "sk-1234567890abcdef"
password = "mysecretpassword123"
"""

    result = reviewer.review(code=vulnerable_code, language="python")

    # Should detect hardcoded secrets
    secret_findings = [f for f in result.findings if 'secret' in f.id.lower() or 'password' in f.title.lower()]
    assert len(secret_findings) > 0


def test_code_quality_analysis():
    """Test code quality analysis"""
    reviewer = CodeReviewer()

    complex_code = """
def complex_function(a, b, c, d, e):
    if a > 0:
        if b > 0:
            if c > 0:
                if d > 0:
                    if e > 0:
                        return a + b + c + d + e
    return 0
"""

    result = reviewer.review(code=complex_code, language="python")

    # Should detect complexity issues
    assert result.score < 100
    quality_findings = [f for f in result.findings if f.category == Category.QUALITY]
    assert len(quality_findings) > 0


def test_clean_code_review():
    """Test that clean code passes review"""
    reviewer = CodeReviewer()

    clean_code = """
def add_numbers(a: int, b: int) -> int:
    '''Add two numbers together.'''
    return a + b
"""

    result = reviewer.review(code=clean_code, language="python")

    # Clean code should have high score
    assert result.score >= 90


def test_performance_issue_detection():
    """Test performance issue detection"""
    reviewer = CodeReviewer()

    slow_code = """
for i in range(1000):
    for j in range(1000):
        result = i * j
"""

    result = reviewer.review(code=slow_code, language="python")

    # Should detect nested loops
    perf_findings = [f for f in result.findings if f.category == Category.PERFORMANCE]
    assert len(perf_findings) > 0


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
