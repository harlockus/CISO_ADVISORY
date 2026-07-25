"""Markdown and professional HTML report generation (untrusted model content)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import markdown as md_lib
from jinja2 import Environment, FileSystemLoader, select_autoescape
from markupsafe import Markup

from .config import Settings, TimeWindow
from .security import (
    ensure_path_inside,
    prepare_report_text,
    safe_filename_component,
    sanitize_html_fragment,
    scrub_secrets,
)


SECTION_ORDER = [
    "Executive Snapshot",
    "High-Visibility Breaches",
    "Threat Landscape (7-Day and 30-Day)",
    "Malicious Libraries and Components",
    "Critical Vulnerabilities and Active Exploitation",
    "Underground and Leak Signals (OSINT)",
    "Foresight and Near-Term Signals",
    "CISO Control Checklist",
    "Classification and Scope Notes",
]


def _slugify(text: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9]+", "-", text.strip().lower()).strip("-")
    # Only safe id characters; prevent attribute injection via heading text
    slug = re.sub(r"[^a-z0-9\-]", "", slug)
    return slug[:80] or "section"


def ensure_heading_ids(markdown_text: str) -> str:
    """Inject safe HTML anchors after ## headings for stable TOC links."""
    lines: list[str] = []
    for line in markdown_text.splitlines():
        m = re.match(r"^(#{2})\s+(.+?)\s*$", line)
        if m:
            title = m.group(2).strip()
            title_clean = re.sub(r"\{#.*?\}$", "", title).strip()
            # Strip raw HTML from heading titles before id generation
            title_clean = re.sub(r"<[^>]+>", "", title_clean)
            lines.append(f"## {title_clean} {{#{_slugify(title_clean)}}}")
        else:
            lines.append(line)
    return "\n".join(lines)


def extract_toc(markdown_text: str) -> list[dict[str, str]]:
    """Build TOC entries from ## headings (titles escaped later by Jinja)."""
    toc: list[dict[str, str]] = []
    for line in markdown_text.splitlines():
        m = re.match(r"^##\s+(.+?)(?:\s+\{#([^}]+)\})?\s*$", line)
        if not m:
            continue
        title = m.group(1).strip()
        title = re.sub(r"\{#.*?\}$", "", title).strip()
        title = re.sub(r"<[^>]+>", "", title)
        sid = _slugify(m.group(2) or title)
        toc.append({"title": title, "id": sid})
    if not toc:
        for title in SECTION_ORDER:
            toc.append({"title": title, "id": _slugify(title)})
    return toc


def markdown_to_html_fragment(markdown_text: str) -> str:
    """Convert Markdown to sanitized HTML fragment (XSS-safe for report embedding)."""
    # Do not enable raw HTML or attribute injection extensions.
    prepared = ensure_heading_ids(markdown_text)
    raw_html = md_lib.markdown(
        prepared,
        extensions=[
            "tables",
            "fenced_code",
            "sane_lists",
            "nl2br",
            # attr_list kept only for our injected {#id} anchors; output is sanitized
            "attr_list",
        ],
        output_format="html5",
    )
    return sanitize_html_fragment(raw_html)


def build_document_markdown(
    body: str,
    *,
    settings: Settings,
    window: TimeWindow,
    window_mode: str,
    focus: str | None,
    model: str,
) -> str:
    """Wrap agent body with a professional markdown header."""
    body = prepare_report_text(body, kind="markdown body")
    generated = datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M %Z")
    window_label = {
        "7d": "7-day primary",
        "30d": "30-day primary",
        "both": "7-day and 30-day",
    }.get(window_mode, window_mode)

    header = [
        "# CISO Advisory Intelligence Brief",
        "",
        f"**As-of date:** {window.as_of_iso}  ",
        f"**Collection window:** {window_label}  ",
        f"**7-day start:** {window.week_start_iso} · **30-day start:** {window.month_start_iso}  ",
        f"**Model:** {scrub_secrets(model)}  ",
        f"**Generated:** {generated}  ",
    ]
    if focus:
        header.append(f"**Focus:** {scrub_secrets(focus)}  ")
    header.extend(
        [
            f"**Prepared for:** {scrub_secrets(settings.author_byline)}  ",
            "",
            "---",
            "",
            body.strip(),
            "",
            "---",
            "",
            "_This brief is generated for defensive security decision support. "
            "Validate critical actions against internal telemetry and primary vendor "
            "advisories before operational change._",
            "",
        ]
    )
    return "\n".join(header)


def render_html_document(
    body_markdown: str,
    *,
    settings: Settings,
    window: TimeWindow,
    window_mode: str,
    focus: str | None,
    model: str,
) -> str:
    """Render a complete professional HTML document from the brief markdown body."""
    body_markdown = prepare_report_text(body_markdown, kind="html body")
    templates_dir = Path(__file__).resolve().parent / "templates"
    env = Environment(
        loader=FileSystemLoader(str(templates_dir)),
        autoescape=select_autoescape(enabled_extensions=("html", "xml", "j2")),
        auto_reload=False,
    )
    template = env.get_template("brief.html.j2")

    prepared = ensure_heading_ids(body_markdown)
    toc = extract_toc(prepared)
    # Sanitized fragment; Markup marks trusted *after* sanitize for Jinja autoescape
    body_html = Markup(markdown_to_html_fragment(body_markdown))

    window_label = {
        "7d": "7-day primary",
        "30d": "30-day primary",
        "both": "7-day · 30-day",
    }.get(window_mode, window_mode)

    generated = datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M %Z")

    return template.render(
        title=f"CISO Advisory Intelligence Brief — {window.as_of_iso}",
        subtitle=(
            "Decision-grade threat intelligence: breaches, active exploitation, "
            "malicious libraries and components, underground OSINT signals, and near-term foresight."
        ),
        as_of=window.as_of_iso,
        window_label=window_label,
        model=scrub_secrets(model),
        focus=scrub_secrets(focus or ""),
        generated_at=generated,
        author_byline=scrub_secrets(settings.author_byline),
        toc=toc,
        body_html=body_html,
    )


@dataclass(frozen=True)
class WrittenReports:
    """Paths written for a successful run."""

    markdown_path: Path
    html_path: Path
    internal_sources_path: Path | None
    stem: str


def write_reports(
    *,
    body_markdown: str,
    settings: Settings,
    window: TimeWindow,
    window_mode: str,
    focus: str | None,
    model: str,
    internal_sources_markdown: str | None = None,
) -> WrittenReports:
    """Write Markdown + HTML (and optional internal sources) under reports_dir only."""
    reports_dir = settings.reports_dir.resolve()
    reports_dir.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    stem = (
        f"ciso-brief-"
        f"{safe_filename_component(window.as_of_iso)}-"
        f"{safe_filename_component(window_mode)}-"
        f"{safe_filename_component(stamp)}"
    )

    md_path = ensure_path_inside(reports_dir, reports_dir / f"{stem}.md")
    html_path = ensure_path_inside(reports_dir, reports_dir / f"{stem}.html")

    full_md = build_document_markdown(
        body_markdown,
        settings=settings,
        window=window,
        window_mode=window_mode,
        focus=focus,
        model=model,
    )
    full_html = render_html_document(
        body_markdown,
        settings=settings,
        window=window,
        window_mode=window_mode,
        focus=focus,
        model=model,
    )

    # Atomic-ish writes: write temp then replace where possible
    _write_text_secure(md_path, full_md)
    _write_text_secure(html_path, full_html)

    internal_path: Path | None = None
    if internal_sources_markdown and internal_sources_markdown.strip():
        internal_path = ensure_path_inside(
            reports_dir, reports_dir / f"{stem}-internal-sources.md"
        )
        internal_body = prepare_report_text(
            internal_sources_markdown, kind="internal sources"
        )
        header = (
            f"# Internal Source Inventory\n\n"
            f"**Paired brief:** `{stem}`  \n"
            f"**As-of:** {window.as_of_iso}  \n"
            f"**Confidential — not for external distribution**\n\n---\n\n"
        )
        _write_text_secure(internal_path, header + internal_body.strip() + "\n")

    latest_md = ensure_path_inside(reports_dir, reports_dir / "latest.md")
    latest_html = ensure_path_inside(reports_dir, reports_dir / "latest.html")
    _write_text_secure(latest_md, full_md)
    _write_text_secure(latest_html, full_html)

    return WrittenReports(
        markdown_path=md_path,
        html_path=html_path,
        internal_sources_path=internal_path,
        stem=stem,
    )


def _write_text_secure(path: Path, content: str) -> None:
    """Write UTF-8 text via temp file, then set restrictive permissions (0o640)."""
    import os
    import stat

    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    data = content.encode("utf-8")
    with open(tmp, "wb") as fh:
        fh.write(data)
        fh.flush()
        try:
            os.fsync(fh.fileno())
        except OSError:
            pass
    tmp.replace(path)
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP)  # 0o640
    except OSError:
        pass
