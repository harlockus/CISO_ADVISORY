"""Command-line interface for the CISO Advisory agent."""

from __future__ import annotations

from datetime import date
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel

from . import __version__
from .agent import run_intelligence_agent
from .config import get_settings, parse_window_flag, resolve_window
from .report import write_reports
from .security import (
    MAX_EXTRA_CHARS,
    MAX_FOCUS_CHARS,
    MAX_TURNS_HARD_CAP,
    clamp_text,
    ensure_path_inside,
    scrub_secrets,
)

app = typer.Typer(
    name="ciso-brief",
    help="CISO Advisory — executive threat intelligence agent (Grok 4.5 + live search).",
    add_completion=False,
    no_args_is_help=True,
)
console = Console(stderr=True)


def _safe_error_message(exc: BaseException) -> str:
    """Show errors without leaking secrets that may appear in exception text."""
    return scrub_secrets(str(exc))[:2_000]


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"ciso-advisory {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Optional[bool] = typer.Option(
        None,
        "--version",
        "-V",
        help="Show version and exit.",
        callback=_version_callback,
        is_eager=True,
    ),
) -> None:
    """CISO Advisory Intelligence Agent."""


@app.command("run")
def run_cmd(
    window: str = typer.Option(
        "both",
        "--window",
        "-w",
        help="Collection emphasis: 7d, 30d, or both.",
    ),
    focus: Optional[str] = typer.Option(
        None,
        "--focus",
        "-f",
        help="Optional sector/technology focus (e.g. 'finance, healthcare, SaaS').",
    ),
    as_of: Optional[str] = typer.Option(
        None,
        "--as-of",
        help="Override as-of date (YYYY-MM-DD). Default: today.",
    ),
    internal_sources: bool = typer.Option(
        False,
        "--internal-sources",
        help="Also write a private internal source inventory markdown file.",
    ),
    extra: Optional[str] = typer.Option(
        None,
        "--extra",
        "-e",
        help="Additional free-text analyst instructions for this run.",
    ),
    open_html: bool = typer.Option(
        False,
        "--open",
        help="Open the HTML report in the default browser when finished.",
    ),
    deep: bool = typer.Option(
        False,
        "--deep",
        help="Deeper research: higher tool budget, ecosystem-by-ecosystem package sweeps, gap-fill second pass.",
    ),
    max_turns: Optional[int] = typer.Option(
        None,
        "--max-turns",
        min=8,
        max=MAX_TURNS_HARD_CAP,
        help=f"Override tool-loop budget (default 40; deep default 80; hard max {MAX_TURNS_HARD_CAP}).",
    ),
) -> None:
    """
    Run full intelligence collection and write Markdown + HTML reports.

    Uses Grok 4.5 with web_search, x_search, and code_execution. Requires XAI_API_KEY.
    """
    try:
        window_mode = parse_window_flag(window)
    except ValueError as exc:
        console.print(f"[red]Error:[/red] {_safe_error_message(exc)}")
        raise typer.Exit(code=2) from exc

    try:
        focus = clamp_text(focus, MAX_FOCUS_CHARS, name="--focus")
        extra = clamp_text(extra, MAX_EXTRA_CHARS, name="--extra")
    except ValueError as exc:
        console.print(f"[red]Error:[/red] {_safe_error_message(exc)}")
        raise typer.Exit(code=2) from exc

    as_of_date: date | None = None
    if as_of:
        try:
            as_of_date = date.fromisoformat(as_of)
        except ValueError as exc:
            console.print("[red]Error:[/red] --as-of must be YYYY-MM-DD")
            raise typer.Exit(code=2) from exc

    try:
        settings = get_settings()
    except RuntimeError as exc:
        console.print(f"[red]Configuration error:[/red] {_safe_error_message(exc)}")
        raise typer.Exit(code=1) from exc

    time_window = resolve_window(as_of_date)

    try:
        result = run_intelligence_agent(
            settings=settings,
            window=time_window,
            window_mode=window_mode,
            focus=focus,
            extra_instructions=extra,
            include_internal_sources=internal_sources,
            deep=deep,
            max_turns_override=max_turns,
            console=console,
        )
    except Exception as exc:  # noqa: BLE001 — surface API/SDK errors cleanly
        console.print(
            Panel(_safe_error_message(exc), title="Agent failed", border_style="red")
        )
        raise typer.Exit(code=1) from exc

    try:
        written = write_reports(
            body_markdown=result.markdown_body,
            settings=settings,
            window=time_window,
            window_mode=window_mode,
            focus=focus,
            model=result.model,
            internal_sources_markdown=result.internal_sources_markdown,
        )
    except Exception as exc:  # noqa: BLE001
        console.print(
            Panel(_safe_error_message(exc), title="Report write failed", border_style="red")
        )
        raise typer.Exit(code=1) from exc

    console.print()
    console.print(
        Panel.fit(
            f"[bold green]Brief ready[/bold green]\n\n"
            f"[bold]Markdown[/bold]\n{written.markdown_path}\n\n"
            f"[bold]HTML[/bold]\n{written.html_path}\n"
            + (
                f"\n[bold]Internal sources[/bold]\n{written.internal_sources_path}\n"
                if written.internal_sources_path
                else ""
            )
            + f"\n[dim]Also updated reports/latest.md and reports/latest.html[/dim]",
            border_style="green",
            title="CISO Advisory",
        )
    )

    if open_html:
        import webbrowser

        # Only open files we just wrote under reports_dir (no arbitrary URLs)
        try:
            html_path = ensure_path_inside(
                settings.reports_dir, written.html_path
            )
        except ValueError as exc:
            console.print(f"[red]Refusing to open path:[/red] {_safe_error_message(exc)}")
            raise typer.Exit(code=1) from exc
        if html_path.suffix.lower() != ".html" or not html_path.is_file():
            console.print("[red]Refusing to open non-HTML report path.[/red]")
            raise typer.Exit(code=1)
        webbrowser.open(html_path.resolve().as_uri())


@app.command("doctor")
def doctor_cmd() -> None:
    """Validate environment and package readiness without calling the API."""
    console.print(f"[bold]ciso-advisory[/bold] {__version__}")
    try:
        settings = get_settings()
    except RuntimeError as exc:
        console.print(f"[red]✗[/red] {exc}")
        raise typer.Exit(code=1) from exc

    console.print("[green]✓[/green] XAI_API_KEY present (value not displayed)")
    console.print(f"[green]✓[/green] Model: {settings.model}")
    console.print(f"[green]✓[/green] Reports dir: {settings.reports_dir}")
    console.print(f"[green]✓[/green] Max turns (standard): {settings.max_turns}")
    console.print(f"[green]✓[/green] Max turns (deep): {settings.deep_max_turns}")
    console.print(f"[green]✓[/green] Max turns hard cap: {MAX_TURNS_HARD_CAP}")

    try:
        from .security import sanitize_html_fragment

        sample = sanitize_html_fragment('<p>ok</p><script>alert(1)</script>')
        if "<script" in sample.lower():
            raise RuntimeError("HTML sanitizer failed to strip script tags")
        console.print("[green]✓[/green] HTML sanitizer active")
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]✗[/red] HTML sanitizer check failed: { _safe_error_message(exc) }")
        raise typer.Exit(code=1) from exc

    try:
        import xai_sdk  # noqa: F401
        from xai_sdk.tools import code_execution, web_search, x_search  # noqa: F401

        console.print("[green]✓[/green] xai-sdk and tools importable")
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]✗[/red] xai-sdk import failed: {_safe_error_message(exc)}")
        raise typer.Exit(code=1) from exc

    tw = resolve_window()
    console.print(
        f"[green]✓[/green] Windows: as-of={tw.as_of_iso} · "
        f"7d from {tw.week_start_iso} · 30d from {tw.month_start_iso}"
    )
    console.print("[bold green]Ready to run:[/bold green] ciso-brief run")


def run() -> None:
    """Entry point for python -m ciso_advisory."""
    app()


if __name__ == "__main__":
    run()
