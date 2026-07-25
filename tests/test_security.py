"""Security unit tests — no API calls."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from ciso_advisory.security import (  # noqa: E402
    clamp_max_turns,
    clamp_text,
    ensure_path_inside,
    prepare_report_text,
    resolve_reports_dir,
    safe_filename_component,
    sanitize_html_fragment,
    sanitize_model_name,
    scrub_secrets,
)
from ciso_advisory.report import markdown_to_html_fragment, render_html_document  # noqa: E402
from ciso_advisory.config import Settings, resolve_window  # noqa: E402


def test_scrub_xai_api_key_style():
    text = "contact support with key xai-abcdefghijklmnopqrstuvwxyz012345"
    out = scrub_secrets(text)
    assert "xai-abcdefghijklmnopqrstuvwxyz012345" not in out
    assert "REDACTED" in out


def test_scrub_bearer():
    text = "Authorization: Bearer supersecrettokenvalue123456"
    out = scrub_secrets(text)
    assert "supersecrettokenvalue123456" not in out


def test_sanitize_strips_script():
    dirty = '<p>Hello</p><script>alert("xss")</script><img src=x onerror=alert(1)>'
    clean = sanitize_html_fragment(dirty)
    assert "<script" not in clean.lower()
    assert "onerror" not in clean.lower()
    assert "Hello" in clean


def test_sanitize_blocks_javascript_href():
    dirty = '<a href="javascript:alert(1)">click</a>'
    clean = sanitize_html_fragment(dirty)
    assert "javascript:" not in clean.lower()


def test_markdown_pipeline_strips_raw_html_script():
    md = "## Title\n\n<script>alert(1)</script>\n\nSafe paragraph."
    html = markdown_to_html_fragment(md)
    assert "<script" not in html.lower()
    assert "Safe paragraph" in html


def test_path_traversal_blocked(tmp_path: Path):
    parent = tmp_path / "reports"
    parent.mkdir()
    with pytest.raises(ValueError):
        ensure_path_inside(parent, tmp_path / "outside.txt")


def test_path_inside_ok(tmp_path: Path):
    parent = tmp_path / "reports"
    parent.mkdir()
    target = parent / "latest.html"
    assert ensure_path_inside(parent, target) == target.resolve()


def test_safe_filename_no_separators():
    assert "/" not in safe_filename_component("../etc/passwd")
    assert ".." not in safe_filename_component("a/../../b")


def test_max_turns_cap():
    assert clamp_max_turns(9999) == 200
    assert clamp_max_turns(3) == 8


def test_clamp_text_rejects_nul():
    with pytest.raises(ValueError):
        clamp_text("a\x00b", 100, name="focus")


def test_model_name_validation():
    assert sanitize_model_name("grok-4.5") == "grok-4.5"
    with pytest.raises(ValueError):
        sanitize_model_name("grok; rm -rf /")


def test_prepare_report_redacts_secrets():
    body = "Key xai-abcdefghijklmnopqrstuvwxyz012345 leaked"
    out = prepare_report_text(body)
    assert "xai-abcdefghijklmnopqrstuvwxyz012345" not in out


def test_html_render_escapes_meta_and_strips_body_xss(tmp_path: Path):
    settings = Settings(
        api_key="secret-key-should-not-appear",
        model="grok-4.5",
        author_byline='Prepared <script>alert(1)</script>',
        reports_dir=tmp_path,
        max_turns=40,
        deep_max_turns=80,
    )
    window = resolve_window()
    html = render_html_document(
        '## Executive Snapshot\n\n<script>alert("xss")</script>\n\n**OK**',
        settings=settings,
        window=window,
        window_mode="both",
        focus='"><img src=x onerror=alert(1)>',
        model="grok-4.5",
    )
    assert "secret-key-should-not-appear" not in html
    # Model XSS must not appear as real tags in the brief body
    article = html.split('class="brief"', 1)[-1].split("</article>", 1)[0]
    assert "<script" not in article.lower()
    assert "<img" not in article.lower()
    # Injected focus is escaped text only (attribute break-out neutralized)
    assert "&lt;img" in html or "&#34;" in html or "&gt;" in html
    assert 'onerror=alert(1)>"' not in html  # raw attribute injection
    assert "Content-Security-Policy" in html
    # Author byline escaped
    assert "&lt;script&gt;" in html


def test_resolve_reports_dir_relative(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.chdir(tmp_path)
    p = resolve_reports_dir("reports", base=tmp_path)
    assert p == (tmp_path / "reports").resolve()
