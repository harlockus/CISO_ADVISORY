"""Configuration and runtime context for the CISO Advisory agent."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from dotenv import load_dotenv

from .security import (
    MAX_AUTHOR_BYLINE_CHARS,
    clamp_max_turns,
    clamp_text,
    resolve_reports_dir,
    sanitize_model_name,
)


def project_root() -> Path:
    """Return repository root (parent of src/)."""
    return Path(__file__).resolve().parents[2]


def load_environment() -> None:
    """Load .env from project root and current working directory only."""
    root_env = project_root() / ".env"
    cwd_env = Path.cwd() / ".env"
    # Never load .env from untrusted arbitrary paths
    if root_env.is_file():
        load_dotenv(root_env, override=False)
    if cwd_env.is_file() and cwd_env.resolve() != root_env.resolve():
        load_dotenv(cwd_env, override=False)


# Default tool-loop budgets
DEFAULT_MAX_TURNS = 40
DEEP_MAX_TURNS = 80


@dataclass(frozen=True)
class Settings:
    """Resolved runtime settings."""

    api_key: str = field(repr=False)  # never appear in logs/repr
    model: str
    author_byline: str
    reports_dir: Path
    max_turns: int
    deep_max_turns: int

    def __str__(self) -> str:  # pragma: no cover
        return (
            f"Settings(model={self.model!r}, reports_dir={self.reports_dir!r}, "
            f"max_turns={self.max_turns}, deep_max_turns={self.deep_max_turns}, "
            f"api_key=***)"
        )


def get_settings() -> Settings:
    """Build settings from environment; raise if API key is missing."""
    load_environment()
    api_key = (os.getenv("XAI_API_KEY") or "").strip()
    if not api_key or api_key.startswith("your_xai"):
        raise RuntimeError(
            "XAI_API_KEY is not set. Copy .env.example to .env and add your key "
            "from https://console.x.ai"
        )
    if "\x00" in api_key:
        raise RuntimeError("XAI_API_KEY contains invalid characters")

    reports_raw = (os.getenv("REPORTS_DIR") or "reports").strip() or "reports"
    try:
        reports_path = resolve_reports_dir(reports_raw)
    except ValueError as exc:
        raise RuntimeError(f"Invalid REPORTS_DIR: {exc}") from exc

    max_turns_raw = os.getenv("XAI_MAX_TURNS", str(DEFAULT_MAX_TURNS)).strip()
    try:
        max_turns = clamp_max_turns(int(max_turns_raw))
    except ValueError:
        max_turns = DEFAULT_MAX_TURNS

    deep_turns_raw = os.getenv("XAI_DEEP_MAX_TURNS", str(DEEP_MAX_TURNS)).strip()
    try:
        deep_max_turns = clamp_max_turns(max(max_turns, int(deep_turns_raw)))
    except ValueError:
        deep_max_turns = clamp_max_turns(max(max_turns, DEEP_MAX_TURNS))

    try:
        model = sanitize_model_name(os.getenv("XAI_MODEL", "grok-4.5") or "grok-4.5")
    except ValueError as exc:
        raise RuntimeError(f"Invalid XAI_MODEL: {exc}") from exc

    byline = os.getenv(
        "AUTHOR_BYLINE",
        "Prepared for executive security leadership",
    )
    try:
        author_byline = clamp_text(
            byline, MAX_AUTHOR_BYLINE_CHARS, name="AUTHOR_BYLINE"
        ) or "Prepared for executive security leadership"
    except ValueError as exc:
        raise RuntimeError(str(exc)) from exc

    return Settings(
        api_key=api_key,
        model=model,
        author_byline=author_byline,
        reports_dir=reports_path,
        max_turns=max_turns,
        deep_max_turns=deep_max_turns,
    )


def resolve_max_turns(
    settings: Settings,
    *,
    deep: bool = False,
    max_turns_override: int | None = None,
) -> int:
    """Pick tool-loop budget: CLI override > deep default > standard default."""
    if max_turns_override is not None:
        return clamp_max_turns(max_turns_override)
    if deep:
        return settings.deep_max_turns
    return settings.max_turns


@dataclass(frozen=True)
class TimeWindow:
    """Calendar windows used for intelligence collection."""

    as_of: date
    week_start: date
    month_start: date
    as_of_iso: str
    week_start_iso: str
    month_start_iso: str


def resolve_window(as_of: date | None = None) -> TimeWindow:
    """Compute today, 7-day, and 30-day lookbacks in local calendar dates."""
    today = as_of or datetime.now(timezone.utc).astimezone().date()
    week_start = today - timedelta(days=7)
    month_start = today - timedelta(days=30)
    return TimeWindow(
        as_of=today,
        week_start=week_start,
        month_start=month_start,
        as_of_iso=today.isoformat(),
        week_start_iso=week_start.isoformat(),
        month_start_iso=month_start.isoformat(),
    )


def parse_window_flag(window: str) -> str:
    """Normalize CLI window flag to 7d | 30d | both."""
    normalized = window.strip().lower()
    aliases = {
        "7": "7d",
        "7d": "7d",
        "week": "7d",
        "weekly": "7d",
        "30": "30d",
        "30d": "30d",
        "month": "30d",
        "monthly": "30d",
        "both": "both",
        "all": "both",
        "full": "both",
    }
    if normalized not in aliases:
        raise ValueError("window must be one of: 7d, 30d, both")
    return aliases[normalized]
