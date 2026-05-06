from __future__ import annotations

from headscan.headers import HEADER_SPECS, Finding, Severity

_SPECS_BY_NAME = {s.name: s for s in HEADER_SPECS}


def analyze(response_headers: dict[str, str]) -> list[Finding]:
    lookup = {k.lower(): v for k, v in response_headers.items()}
    findings: list[Finding] = []
    for spec in HEADER_SPECS:
        value = lookup.get(spec.name.lower())
        findings.append(spec.evaluate(value))
    return findings


def scored_weight(finding: Finding) -> float:
    spec = _SPECS_BY_NAME.get(finding.header)
    if spec is None or spec.deprecated:
        return 0.0
    if finding.severity == Severity.PASS:
        return float(spec.weight)
    if finding.severity == Severity.WARN:
        return float(spec.weight) * 0.5
    return 0.0
