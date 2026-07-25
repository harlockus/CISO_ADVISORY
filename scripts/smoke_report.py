#!/usr/bin/env python3
"""Offline smoke test for Markdown/HTML report rendering (no API calls)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from ciso_advisory.config import Settings, resolve_window  # noqa: E402
from ciso_advisory.report import write_reports  # noqa: E402

SAMPLE = """
## Executive Snapshot
1. Rotate credentials for any systems using recently disclosed compromised packages.
2. Patch internet-facing appliances under active exploitation.
3. Validate MFA enforcement on privileged SaaS admin roles.
4. Review email security rules for current phishing lures.
5. Confirm offline backup integrity for ransomware resilience.

- High-signal: sample items only for offline rendering.

## High-Visibility Breaches
| Victim | Actor | Exploitation | Impact | Confidence | CISO action |
|--------|-------|--------------|--------|------------|-------------|
| Example Corp (sample) | Unknown | Credential stuffing on VPN | Limited data access | SIGNAL | Force password reset; review VPN logs |

## Threat Landscape (7-Day and 30-Day)
### 7-Day
- Sample ransomware affiliate activity notes (offline fixture).

### 30-Day
- Broader identity attack trend notes (offline fixture).

## Malicious Libraries and Components
| Component | Ecosystem | Version(s) | Malice type | First seen / disclosed | Campaign / actor | Confidence | Immediate action |
|-----------|-----------|------------|-------------|------------------------|------------------|------------|------------------|
| example-malicious-pkg | npm | 1.2.3 | Infostealer | 2026-07-20 | Unknown | SIGNAL | Remove dependency; rotate secrets; scan endpoints |

## Critical Vulnerabilities and Active Exploitation
- CVE-XXXX-YYYY (sample): internet-facing product under active exploitation — patch or isolate.

## Underground and Leak Signals (OSINT)
- Sample public reporting on credential dump chatter (offline fixture).

## Foresight and Near-Term Signals
- Signal: increased targeting of SSO apps — prep adaptive MFA and session review.

## CISO Control Checklist
- [ ] Identity: privileged access review
- [ ] Supply chain: blocklist sample package
- [ ] Vulnerability: emergency change window

## Classification and Scope Notes
Offline smoke-test content only — not live intelligence.
""".strip()


def main() -> int:
    settings = Settings(
        api_key="test-not-used",
        model="grok-4.5",
        author_byline="Smoke test — executive security leadership",
        reports_dir=ROOT / "reports",
        max_turns=40,
        deep_max_turns=80,
    )
    window = resolve_window()
    written = write_reports(
        body_markdown=SAMPLE,
        settings=settings,
        window=window,
        window_mode="both",
        focus="smoke-test",
        model="grok-4.5",
        internal_sources_markdown="## Internal Source Inventory\n\n- Smoke test fixture only.\n",
    )
    assert written.markdown_path.exists()
    assert written.html_path.exists()
    html = written.html_path.read_text(encoding="utf-8")
    assert "Malicious Libraries and Components" in html
    assert "CISO Advisory" in html
    print("OK")
    print(written.markdown_path)
    print(written.html_path)
    if written.internal_sources_path:
        print(written.internal_sources_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
