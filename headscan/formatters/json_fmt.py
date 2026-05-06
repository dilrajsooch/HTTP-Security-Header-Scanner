from __future__ import annotations

import json
from typing import Any

from headscan.headers import Finding
from headscan.grader import Grade


def finding_to_dict(f: Finding) -> dict[str, Any]:
    d: dict[str, Any] = {
        "header": f.header,
        "severity": f.severity.value,
        "message": f.message,
    }
    if f.remediation:
        d["remediation"] = f.remediation
    return d


def build_report(
    url: str,
    findings: list[Finding],
    grade_result: Grade,
) -> dict[str, Any]:
    return {
        "url": url,
        "grade": grade_result.letter,
        "score": grade_result.score,
        "max_score": grade_result.max_score,
        "percentage": round(grade_result.percentage, 1),
        "findings": [finding_to_dict(f) for f in findings],
    }


def dumps(reports: list[dict[str, Any]]) -> str:
    return json.dumps(reports, indent=2)
