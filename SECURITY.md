# Security Policy

`raksa-siem` (Layer 6 (observability-siem) of the Raksa Security Suite) is built for strictly defensive auditing, baseline verification, and bounded local inspection.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.3.x` | Yes |
| `< 0.3.0` | Security fixes on `0.3.x` |

## Defensive Scope

- Analysis runs without destructive mutation of audited targets.
- File reads, HTTP/MCP frames, and regex/archive parsers enforce strict size and recursion bounds.
- Sensitive values discovered during audits are redacted before report/MCP emission.

## Reporting a Vulnerability

Please report security issues (such as parser DoS, SSRF/path-guard bypasses, or MCP transport bugs) privately via GitHub Security Advisories before public disclosure:

https://github.com/luminariadev/raksa-siem/security/advisories/new
