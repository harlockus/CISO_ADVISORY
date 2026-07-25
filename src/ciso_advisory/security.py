"""Security helpers: sanitization, secret scrubbing, path and input validation.

Trust model
-----------
- Local CLI only; no network server / multi-tenant surface in this package.
- Model and tool output is **untrusted** (prompt injection, poisoned pages, XSS).
- API keys never leave process memory into reports or logs.
- File writes are confined to a resolved reports directory with safe basenames.
"""

from __future__ import annotations

import re
from pathlib import Path

# Optional high-quality HTML sanitizer (nh3). Fallback to strict stdlib-ish cleaning.
try:
    import nh3

    _HAS_NH3 = True
except ImportError:  # pragma: no cover
    nh3 = None  # type: ignore[assignment]
    _HAS_NH3 = False


# Hard caps (cost / DoS / prompt abuse)
MAX_FOCUS_CHARS = 500
MAX_EXTRA_CHARS = 4_000
MAX_AUTHOR_BYLINE_CHARS = 200
MAX_MODEL_NAME_CHARS = 64
MAX_TURNS_HARD_CAP = 200
MAX_REPORT_BODY_CHARS = 2_000_000  # ~2MB of markdown text
MAX_FILENAME_COMPONENT = 80

# Patterns that must never appear in written reports
_SECRET_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"(?i)\b(xai-[A-Za-z0-9_\-]{20,})\b"),
    re.compile(r"(?i)\b(sk-[A-Za-z0-9_\-]{20,})\b"),
    re.compile(r"(?i)\b(api[_-]?key\s*[=:]\s*)([^\s'\"\\]{8,})"),
    re.compile(r"(?i)(authorization\s*:\s*bearer\s+)([A-Za-z0-9\-._~+/]+=*)"),
    re.compile(r"(?i)(x-api-key\s*[=:]\s*)([^\s'\"\\]{8,})"),
    re.compile(
        r"(?i)(XAI_API_KEY\s*[=:]\s*)([^\s'\"\\]{8,})"
    ),
]

# Allowed HTML after Markdown conversion (presentation only; no scripts/handlers)
_ALLOWED_TAGS = {
    "a",
    "abbr",
    "b",
    "blockquote",
    "br",
    "caption",
    "code",
    "col",
    "colgroup",
    "div",
    "em",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "hr",
    "i",
    "li",
    "ol",
    "p",
    "pre",
    "span",
    "strong",
    "sub",
    "sup",
    "table",
    "tbody",
    "td",
    "th",
    "thead",
    "tr",
    "ul",
}

_ALLOWED_ATTRIBUTES: dict[str, set[str]] = {
    # Note: do not include "rel" on <a> when link_rel= is set (nh3 manages it)
    "a": {"href", "title"},
    "code": {"class"},
    "div": {"class", "id"},
    "h1": {"id"},
    "h2": {"id"},
    "h3": {"id"},
    "h4": {"id"},
    "h5": {"id"},
    "h6": {"id"},
    "span": {"class", "id"},
    "td": {"colspan", "rowspan"},
    "th": {"colspan", "rowspan", "scope"},
    "col": {"span"},
    "colgroup": {"span"},
}

_ALLOWED_URL_SCHEMES = {"http", "https", "mailto"}


def scrub_secrets(text: str) -> str:
    """Redact API keys and credential-like strings from text before persistence."""
    if not text:
        return text
    out = text
    for pat in _SECRET_PATTERNS:
        if pat.groups >= 2:
            out = pat.sub(lambda m: f"{m.group(1)}[REDACTED]", out)
        else:
            out = pat.sub("[REDACTED_SECRET]", out)
    return out


def clamp_text(value: str | None, max_chars: int, *, name: str = "input") -> str | None:
    """Return stripped text limited to max_chars; None stays None."""
    if value is None:
        return None
    text = value.strip()
    if not text:
        return None
    if len(text) > max_chars:
        raise ValueError(f"{name} exceeds maximum length of {max_chars} characters")
    # Reject NULs (path / embedding issues)
    if "\x00" in text:
        raise ValueError(f"{name} contains NUL bytes")
    return text


def sanitize_model_name(model: str) -> str:
    """Allow only safe model id characters."""
    cleaned = (model or "").strip()
    if not cleaned or len(cleaned) > MAX_MODEL_NAME_CHARS:
        raise ValueError("Invalid model name")
    if not re.fullmatch(r"[A-Za-z0-9._\-]+", cleaned):
        raise ValueError("Model name contains disallowed characters")
    return cleaned


def clamp_max_turns(value: int) -> int:
    """Bound tool-loop budget to a safe operational range."""
    return max(8, min(int(value), MAX_TURNS_HARD_CAP))


def safe_filename_component(value: str, *, fallback: str = "x") -> str:
    """Reduce a string to a filesystem-safe path component (no separators)."""
    cleaned = re.sub(r"[^A-Za-z0-9._\-]+", "-", value.strip())
    cleaned = cleaned.replace("..", ".")
    while ".." in cleaned:
        cleaned = cleaned.replace("..", ".")
    cleaned = re.sub(r"-+", "-", cleaned)
    cleaned = cleaned.strip(".-")[:MAX_FILENAME_COMPONENT]
    return cleaned or fallback


def resolve_reports_dir(raw: str, *, base: Path | None = None) -> Path:
    """
    Resolve REPORTS_DIR safely.

    - Relative paths resolve under base (cwd by default).
    - Absolute paths are allowed but normalized (no `..` residual).
    - Rejects NUL and empty values.
    """
    if not raw or not raw.strip():
        raise ValueError("REPORTS_DIR is empty")
    if "\x00" in raw:
        raise ValueError("REPORTS_DIR contains NUL bytes")

    base = (base or Path.cwd()).resolve()
    path = Path(raw.strip()).expanduser()
    if not path.is_absolute():
        path = (base / path).resolve()
    else:
        path = path.resolve()

    # Ensure we never treat a regular file as a reports directory target accidentally
    if path.exists() and not path.is_dir():
        raise ValueError(f"REPORTS_DIR exists and is not a directory: {path}")

    return path


def ensure_path_inside(parent: Path, child: Path) -> Path:
    """Resolve child and ensure it stays under parent (path-traversal guard)."""
    parent_r = parent.resolve()
    child_r = child.resolve()
    try:
        child_r.relative_to(parent_r)
    except ValueError as exc:
        raise ValueError("Refusing to write outside the reports directory") from exc
    return child_r


def sanitize_html_fragment(html: str) -> str:
    """
    Sanitize untrusted HTML from Markdown conversion.

    Strips scripts, event handlers, javascript: URLs, and unknown tags/attrs.
    Preserves structure needed for professional briefs (tables, headings, code).
    """
    if not html:
        return ""

    if _HAS_NH3:
        cleaned = nh3.clean(
            html,
            tags=_ALLOWED_TAGS,
            attributes=_ALLOWED_ATTRIBUTES,
            url_schemes=_ALLOWED_URL_SCHEMES,
            link_rel="noopener noreferrer",
            strip_comments=True,
        )
        return cleaned

    # Minimal fallback if nh3 is unavailable: strip the most dangerous constructs.
    return _fallback_strip_dangerous_html(html)


_SCRIPT_STYLE_RE = re.compile(
    r"(?is)<\s*(script|style|iframe|object|embed|form|input|button|textarea|link|meta)\b[^>]*>.*?</\s*\1\s*>"
)
_SELF_DANGEROUS_RE = re.compile(
    r"(?is)<\s*(script|iframe|object|embed|form|input|button|textarea|link|meta)\b[^>]*/?\s*>"
)
_ON_ATTR_RE = re.compile(r"(?i)\s+on[a-z]+\s*=\s*('[^']*'|\"[^\"]*\"|[^\s>]+)")
_JS_HREF_RE = re.compile(r"(?i)\s(href|src|xlink:href)\s*=\s*(['\"])\s*javascript:[^'\"]*\2")
_DATA_HREF_RE = re.compile(r"(?i)\s(href|src)\s*=\s*(['\"])\s*data:[^'\"]*\2")


def _fallback_strip_dangerous_html(html: str) -> str:
    out = _SCRIPT_STYLE_RE.sub("", html)
    out = _SELF_DANGEROUS_RE.sub("", out)
    out = _ON_ATTR_RE.sub("", out)
    out = _JS_HREF_RE.sub("", out)
    out = _DATA_HREF_RE.sub("", out)
    return out


def prepare_report_text(text: str, *, kind: str = "body") -> str:
    """Scrub secrets and enforce size limits on model output before writing."""
    if text is None:
        return ""
    if len(text) > MAX_REPORT_BODY_CHARS:
        raise ValueError(
            f"Report {kind} exceeds maximum size ({MAX_REPORT_BODY_CHARS} characters)"
        )
    return scrub_secrets(text)
