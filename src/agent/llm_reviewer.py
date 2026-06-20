"""
LLM-Based Code Reviewer
Uses Large Language Models for advanced code review tasks.
"""

import json
from typing import List, Dict, Any, Optional
from loguru import logger

try:
    from langchain_community.llms import Ollama
    from langchain.prompts import PromptTemplate
    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False
    logger.warning("LangChain not available - LLM review will be disabled")

from .code_reviewer import Finding, Severity, Category


class LLMReviewer:
    """
    LLM-powered code reviewer for complex analysis.

    Analyzes:
    - Logic errors
    - Edge cases
    - Design patterns
    - API design
    - Code readability
    - Architecture issues
    """

    def __init__(
        self,
        model_name: str = "codellama:13b",
        temperature: float = 0.2,
        max_tokens: int = 2000
    ):
        """
        Initialize LLM reviewer.

        Args:
            model_name: Ollama model name
            temperature: Model temperature (lower = more focused)
            max_tokens: Maximum tokens for code context
        """
        self.model_name = model_name
        self.temperature = temperature
        self.max_tokens = max_tokens

        if LANGCHAIN_AVAILABLE:
            self.llm = Ollama(
                model=model_name,
                temperature=temperature,
                num_ctx=8192
            )
            logger.info(f"LLMReviewer initialized with {model_name}")
        else:
            self.llm = None
            logger.warning("LLM reviewer initialized without LangChain")

    def review(
        self,
        code: str,
        language: str,
        file_path: str,
        context: Optional[str] = None
    ) -> List[Finding]:
        """
        Perform LLM-based code review.

        Args:
            code: Source code to review
            language: Programming language
            file_path: File path for reporting
            context: Optional context about code purpose

        Returns:
            List of findings from LLM analysis
        """
        if not LANGCHAIN_AVAILABLE or not self.llm:
            logger.debug("LLM review skipped - LangChain not available")
            return []

        findings = []

        try:
            # Logic and bug analysis
            findings.extend(self._analyze_logic(code, language, file_path, context))

            # Design pattern analysis
            findings.extend(self._analyze_design(code, language, file_path, context))

            # Readability analysis
            findings.extend(self._analyze_readability(code, language, file_path))

        except Exception as e:
            logger.error(f"LLM review error: {e}")

        logger.info(f"LLM review found {len(findings)} issues in {file_path}")
        return findings

    def _analyze_logic(
        self,
        code: str,
        language: str,
        file_path: str,
        context: Optional[str]
    ) -> List[Finding]:
        """Analyze code for logic errors and bugs"""
        findings = []

        prompt = PromptTemplate(
            input_variables=["code", "language", "context"],
            template="""You are an expert code reviewer. Analyze this {language} code for:

1. Logic errors and potential bugs
2. Unhandled edge cases (null/undefined, empty arrays, boundary conditions)
3. Race conditions or concurrency issues
4. Off-by-one errors
5. Incorrect assumptions

Context: {context}

Code:
```{language}
{code}
```

Return ONLY a valid JSON array of issues. Each issue must have:
- severity: "critical", "high", "medium", or "low"
- title: Brief description (max 60 chars)
- description: Detailed explanation
- line_number: Estimated line number (integer)
- suggestion: How to fix it

Example:
[
  {{
    "severity": "high",
    "title": "Potential null pointer dereference",
    "description": "Variable 'user' may be null when accessing user.name",
    "line_number": 15,
    "suggestion": "Add null check: if (user && user.name)"
  }}
]

If no issues, return: []
"""
        )

        try:
            # Truncate code if too long
            code_snippet = code[:self.max_tokens] if len(code) > self.max_tokens else code

            response = self.llm(prompt.format(
                code=code_snippet,
                language=language,
                context=context or "No additional context provided"
            ))

            # Parse JSON response
            issues = self._parse_llm_response(response)

            for issue in issues:
                findings.append(Finding(
                    id=f"llm-logic-{issue['line_number']}",
                    severity=self._parse_severity(issue.get('severity', 'medium')),
                    category=Category.BUG,
                    title=issue['title'],
                    description=issue['description'],
                    file=file_path,
                    line_number=issue.get('line_number', 1),
                    code_snippet=self._extract_line(code, issue.get('line_number', 1)),
                    suggestion=issue.get('suggestion', ''),
                    confidence=0.7  # LLM findings have lower confidence
                ))

        except Exception as e:
            logger.debug(f"Logic analysis failed: {e}")

        return findings

    def _analyze_design(
        self,
        code: str,
        language: str,
        file_path: str,
        context: Optional[str]
    ) -> List[Finding]:
        """Analyze code design and architecture"""
        findings = []

        prompt = PromptTemplate(
            input_variables=["code", "language", "context"],
            template="""You are a software architecture expert. Review this {language} code for:

1. Design pattern violations (SOLID principles)
2. Separation of concerns issues
3. God objects / classes doing too much
4. Tight coupling
5. Missing abstractions

Context: {context}

Code:
```{language}
{code}
```

Return ONLY valid JSON array format:
[
  {{
    "severity": "medium",
    "title": "Violation of Single Responsibility Principle",
    "description": "Class handles both business logic and data persistence",
    "line_number": 25,
    "suggestion": "Extract persistence logic to separate repository class"
  }}
]

Return [] if no issues.
"""
        )

        try:
            code_snippet = code[:self.max_tokens]

            response = self.llm(prompt.format(
                code=code_snippet,
                language=language,
                context=context or "No context"
            ))

            issues = self._parse_llm_response(response)

            for issue in issues:
                findings.append(Finding(
                    id=f"llm-design-{issue['line_number']}",
                    severity=self._parse_severity(issue.get('severity', 'medium')),
                    category=Category.BEST_PRACTICE,
                    title=issue['title'],
                    description=issue['description'],
                    file=file_path,
                    line_number=issue.get('line_number', 1),
                    code_snippet=self._extract_line(code, issue.get('line_number', 1)),
                    suggestion=issue.get('suggestion', ''),
                    confidence=0.6
                ))

        except Exception as e:
            logger.debug(f"Design analysis failed: {e}")

        return findings

    def _analyze_readability(
        self,
        code: str,
        language: str,
        file_path: str
    ) -> List[Finding]:
        """Analyze code readability"""
        findings = []

        prompt = PromptTemplate(
            input_variables=["code", "language"],
            template="""Review this {language} code for readability:

1. Unclear variable/function names
2. Complex expressions that need breaking down
3. Missing or unclear comments
4. Confusing control flow
5. Magic numbers/strings

Code:
```{language}
{code}
```

Return JSON array:
[
  {{
    "severity": "low",
    "title": "Unclear variable name",
    "description": "Variable 'x' has unclear purpose",
    "line_number": 10,
    "suggestion": "Rename to descriptive name like 'user_count'"
  }}
]

Return [] if code is readable.
"""
        )

        try:
            code_snippet = code[:self.max_tokens]

            response = self.llm(prompt.format(
                code=code_snippet,
                language=language
            ))

            issues = self._parse_llm_response(response)

            for issue in issues[:3]:  # Limit readability findings
                findings.append(Finding(
                    id=f"llm-readability-{issue['line_number']}",
                    severity=Severity.LOW,
                    category=Category.STYLE,
                    title=issue['title'],
                    description=issue['description'],
                    file=file_path,
                    line_number=issue.get('line_number', 1),
                    code_snippet=self._extract_line(code, issue.get('line_number', 1)),
                    suggestion=issue.get('suggestion', ''),
                    confidence=0.5
                ))

        except Exception as e:
            logger.debug(f"Readability analysis failed: {e}")

        return findings

    def _parse_llm_response(self, response: str) -> List[Dict[str, Any]]:
        """Parse LLM JSON response"""
        try:
            # Extract JSON from response (LLM might add extra text)
            json_start = response.find('[')
            json_end = response.rfind(']') + 1

            if json_start >= 0 and json_end > json_start:
                json_str = response[json_start:json_end]
                issues = json.loads(json_str)

                if isinstance(issues, list):
                    return issues

        except json.JSONDecodeError as e:
            logger.debug(f"Failed to parse LLM response as JSON: {e}")
        except Exception as e:
            logger.debug(f"Error parsing LLM response: {e}")

        return []

    def _parse_severity(self, severity_str: str) -> Severity:
        """Parse severity string to enum"""
        severity_map = {
            'critical': Severity.CRITICAL,
            'high': Severity.HIGH,
            'medium': Severity.MEDIUM,
            'low': Severity.LOW,
            'info': Severity.INFO
        }
        return severity_map.get(severity_str.lower(), Severity.MEDIUM)

    def _extract_line(self, code: str, line_number: int, context: int = 2) -> str:
        """Extract code line with context"""
        lines = code.splitlines()

        if not lines or line_number < 1:
            return ""

        line_idx = min(line_number - 1, len(lines) - 1)
        start = max(0, line_idx - context)
        end = min(len(lines), line_idx + context + 1)

        return "\n".join(lines[start:end])
