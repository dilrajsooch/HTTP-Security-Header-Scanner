# headscan

A fast, concurrent HTTP security header scanner that grades websites A–F and provides actionable remediation.

![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

## What it checks

| Header | Weight | Key checks |
|--------|--------|------------|
| Strict-Transport-Security | 20 | Present, max-age ≥ 1 year, includeSubDomains |
| Content-Security-Policy | 20 | Present, no unsafe-inline/unsafe-eval |
| X-Frame-Options | 15 | DENY or SAMEORIGIN |
| X-Content-Type-Options | 15 | nosniff |
| Referrer-Policy | 10 | Present, not unsafe-url |
| Permissions-Policy | 10 | Present, not empty |
| Cross-Origin-Opener-Policy | 5 | Present |
| Cross-Origin-Resource-Policy | 5 | Present |
| X-XSS-Protection | 0 | Deprecated — noted but not scored |

## Installation

```bash
git clone https://github.com/dilrajsooch/HTTP-Security-Header-Scanner.git
cd HTTP-Security-Header-Scanner
pip install -e ".[dev]"
```

## Usage

**Scan a single site:**

```bash
headscan https://example.com
```

**Scan multiple sites:**

```bash
headscan https://example.com https://github.com https://google.com
```

**Scan from a file (one URL per line):**

```bash
headscan -f urls.txt
```

**JSON output (for CI/CD pipelines):**

```bash
headscan https://example.com --json
```

**Save JSON report to file:**

```bash
headscan https://example.com --json -o report.json
```

**Control concurrency for large batches:**

```bash
headscan -f urls.txt -c 20
```

## Sample output

```
──────────────────────────── https://example.com ─────────────────────────────
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Header                       ┃ Status ┃ Detail               ┃ Remediation           ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━┩
│ Strict-Transport-Security    │  PASS  │ Configured correctly │                       │
│ Content-Security-Policy      │  FAIL  │ Header missing       │ Define a CSP. Start   │
│                              │        │                      │ with: default-src     │
│                              │        │                      │ 'self';               │
│ X-Frame-Options              │  PASS  │ Set to DENY          │                       │
│ X-Content-Type-Options       │  PASS  │ Set to nosniff       │                       │
│ Referrer-Policy              │  WARN  │ unsafe-url leaks     │ Use 'strict-origin-   │
│                              │        │ full URL             │ when-cross-origin'    │
│ Permissions-Policy           │  FAIL  │ Header missing       │ Restrict camera,      │
│                              │        │                      │ microphone, etc.      │
│ Cross-Origin-Opener-Policy   │  PASS  │ Set to same-origin   │                       │
│ Cross-Origin-Resource-Policy │  PASS  │ Set to same-origin   │                       │
│ X-XSS-Protection             │  INFO  │ Not set (deprecated) │                       │
└──────────────────────────────┴────────┴──────────────────────┴───────────────────────┘
  Grade: C  (70/100 — 70%)
```

## Grading

| Grade | Score |
|-------|-------|
| A | 90–100% |
| B | 80–89% |
| C | 70–79% |
| D | 60–69% |
| F | < 60% |

## Running tests

```bash
pytest -v
```

## License

MIT
