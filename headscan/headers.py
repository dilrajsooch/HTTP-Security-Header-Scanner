from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum


class Severity(Enum):
    PASS = "pass"
    WARN = "warn"
    FAIL = "fail"
    INFO = "info"


@dataclass(frozen=True)
class Finding:
    header: str
    severity: Severity
    message: str
    remediation: str | None = None


@dataclass(frozen=True)
class HeaderSpec:
    name: str
    weight: int
    evaluate: Callable[[str | None], Finding]
    deprecated: bool = False


def _eval_hsts(value: str | None) -> Finding:
    name = "Strict-Transport-Security"
    if value is None:
        return Finding(
            name, Severity.FAIL,
            "Header missing",
            "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
        )
    lower = value.lower()
    match = re.search(r"max-age=(\d+)", lower)
    if not match:
        return Finding(
            name, Severity.FAIL,
            "max-age directive missing",
            "Set max-age to at least 31536000 (1 year).",
        )
    max_age = int(match.group(1))
    if max_age < 31536000:
        return Finding(
            name, Severity.WARN,
            f"max-age={max_age} is below recommended 31536000",
            "Increase max-age to at least 31536000.",
        )
    if "includesubdomains" not in lower:
        return Finding(
            name, Severity.WARN,
            "Missing includeSubDomains directive",
            "Add 'includeSubDomains' to cover all subdomains.",
        )
    return Finding(name, Severity.PASS, f"Configured correctly (max-age={max_age}, includeSubDomains)")


def _eval_csp(value: str | None) -> Finding:
    name = "Content-Security-Policy"
    if value is None:
        return Finding(
            name, Severity.FAIL,
            "Header missing",
            "Define a Content-Security-Policy. Start with: default-src 'self';",
        )
    lower = value.lower()
    issues = []
    if "'unsafe-inline'" in lower:
        issues.append("'unsafe-inline' allows inline scripts/styles")
    if "'unsafe-eval'" in lower:
        issues.append("'unsafe-eval' allows eval()")
    if "default-src" not in lower and "script-src" not in lower:
        issues.append("No default-src or script-src directive found")
    if issues:
        return Finding(
            name, Severity.WARN,
            "; ".join(issues),
            "Remove unsafe-inline/unsafe-eval. Use nonces or hashes instead.",
        )
    return Finding(name, Severity.PASS, "Policy defined with no obvious weaknesses")


def _eval_x_frame_options(value: str | None) -> Finding:
    name = "X-Frame-Options"
    if value is None:
        return Finding(
            name, Severity.FAIL,
            "Header missing",
            "Add 'X-Frame-Options: DENY' or 'SAMEORIGIN' to prevent clickjacking.",
        )
    upper = value.strip().upper()
    if upper in ("DENY", "SAMEORIGIN"):
        return Finding(name, Severity.PASS, f"Set to {upper}")
    return Finding(
        name, Severity.WARN,
        f"Unexpected value: {value}",
        "Use 'DENY' or 'SAMEORIGIN'.",
    )


def _eval_x_content_type_options(value: str | None) -> Finding:
    name = "X-Content-Type-Options"
    if value is None:
        return Finding(
            name, Severity.FAIL,
            "Header missing",
            "Add 'X-Content-Type-Options: nosniff' to prevent MIME-type sniffing.",
        )
    if value.strip().lower() == "nosniff":
        return Finding(name, Severity.PASS, "Set to nosniff")
    return Finding(
        name, Severity.WARN,
        f"Unexpected value: {value}",
        "Set value to 'nosniff'.",
    )


def _eval_referrer_policy(value: str | None) -> Finding:
    name = "Referrer-Policy"
    if value is None:
        return Finding(
            name, Severity.FAIL,
            "Header missing",
            "Add 'Referrer-Policy: strict-origin-when-cross-origin' or stricter.",
        )
    unsafe = {"unsafe-url"}
    if value.strip().lower() in unsafe:
        return Finding(
            name, Severity.WARN,
            "unsafe-url leaks full URL to all origins",
            "Use 'strict-origin-when-cross-origin' or 'no-referrer'.",
        )
    return Finding(name, Severity.PASS, f"Set to {value.strip()}")


def _eval_permissions_policy(value: str | None) -> Finding:
    name = "Permissions-Policy"
    if value is None:
        return Finding(
            name, Severity.FAIL,
            "Header missing",
            "Add a Permissions-Policy to restrict browser features (camera, microphone, geolocation).",
        )
    if not value.strip():
        return Finding(
            name, Severity.WARN,
            "Policy is empty",
            "Specify feature restrictions, e.g. 'camera=(), microphone=(), geolocation=()'.",
        )
    return Finding(name, Severity.PASS, "Policy defined")


def _eval_x_xss_protection(value: str | None) -> Finding:
    name = "X-XSS-Protection"
    if value is None:
        return Finding(name, Severity.INFO, "Not set (deprecated header, no penalty)")
    return Finding(
        name, Severity.INFO,
        f"Set to {value.strip()} (deprecated — modern browsers ignore this)",
    )


def _eval_coop(value: str | None) -> Finding:
    name = "Cross-Origin-Opener-Policy"
    if value is None:
        return Finding(
            name, Severity.FAIL,
            "Header missing",
            "Add 'Cross-Origin-Opener-Policy: same-origin' to isolate browsing context.",
        )
    return Finding(name, Severity.PASS, f"Set to {value.strip()}")


def _eval_corp(value: str | None) -> Finding:
    name = "Cross-Origin-Resource-Policy"
    if value is None:
        return Finding(
            name, Severity.FAIL,
            "Header missing",
            "Add 'Cross-Origin-Resource-Policy: same-origin' to protect against cross-origin reads.",
        )
    return Finding(name, Severity.PASS, f"Set to {value.strip()}")


HEADER_SPECS: list[HeaderSpec] = [
    HeaderSpec("Strict-Transport-Security", weight=20, evaluate=_eval_hsts),
    HeaderSpec("Content-Security-Policy", weight=20, evaluate=_eval_csp),
    HeaderSpec("X-Frame-Options", weight=15, evaluate=_eval_x_frame_options),
    HeaderSpec("X-Content-Type-Options", weight=15, evaluate=_eval_x_content_type_options),
    HeaderSpec("Referrer-Policy", weight=10, evaluate=_eval_referrer_policy),
    HeaderSpec("Permissions-Policy", weight=10, evaluate=_eval_permissions_policy),
    HeaderSpec("Cross-Origin-Opener-Policy", weight=5, evaluate=_eval_coop),
    HeaderSpec("Cross-Origin-Resource-Policy", weight=5, evaluate=_eval_corp),
    HeaderSpec("X-XSS-Protection", weight=0, evaluate=_eval_x_xss_protection, deprecated=True),
]
