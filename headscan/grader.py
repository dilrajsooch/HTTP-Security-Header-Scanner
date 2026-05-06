from __future__ import annotations

from dataclasses import dataclass

from headscan.analyzer import scored_weight
from headscan.headers import Finding, HEADER_SPECS


@dataclass(frozen=True)
class Grade:
    letter: str
    score: float
    max_score: float

    @property
    def percentage(self) -> float:
        if self.max_score == 0:
            return 0.0
        return (self.score / self.max_score) * 100


def grade(findings: list[Finding]) -> Grade:
    max_score = float(sum(s.weight for s in HEADER_SPECS if not s.deprecated))
    score = sum(scored_weight(f) for f in findings)
    pct = (score / max_score) * 100 if max_score > 0 else 0.0

    if pct >= 90:
        letter = "A"
    elif pct >= 80:
        letter = "B"
    elif pct >= 70:
        letter = "C"
    elif pct >= 60:
        letter = "D"
    else:
        letter = "F"

    return Grade(letter=letter, score=score, max_score=max_score)


_GRADE_ORDER = {"A": 0, "B": 1, "C": 2, "D": 3, "F": 4}


def grade_below(letter: str, threshold: str) -> bool:
    return _GRADE_ORDER[letter] > _GRADE_ORDER[threshold]
