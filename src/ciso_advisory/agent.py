"""Grok 4.5 agent with web_search, x_search, and code_execution."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime

from rich.console import Console
from rich.panel import Panel
from xai_sdk import Client
from xai_sdk.chat import system, user
from xai_sdk.tools import code_execution, web_search, x_search

from .config import Settings, TimeWindow, resolve_max_turns
from .prompts import (
    SYSTEM_CHARTER,
    build_deep_gapfill_prompt,
    build_internal_sources_prompt,
    build_user_prompt,
)
from .security import scrub_secrets

ProgressCallback = Callable[[str], None]


@dataclass
class AgentResult:
    """Raw outputs from an intelligence run."""

    markdown_body: str
    internal_sources_markdown: str | None
    model: str
    as_of_iso: str
    window_mode: str
    focus: str | None
    tool_calls_seen: list[str] = field(default_factory=list)
    citations: list[str] = field(default_factory=list)
    usage_summary: str = ""
    depth: str = "standard"
    max_turns_used: int = 0


def _extract_text(response) -> str:
    """Best-effort extraction of final text content from an xAI response."""
    content = getattr(response, "content", None)
    if isinstance(content, str) and content.strip():
        return content.strip()

    output_text = getattr(response, "output_text", None)
    if isinstance(output_text, str) and output_text.strip():
        return output_text.strip()

    return (str(content) if content is not None else "").strip()


def _collect_citations(response) -> list[str]:
    raw = getattr(response, "citations", None) or []
    out: list[str] = []
    for item in raw:
        if isinstance(item, str):
            out.append(item)
        else:
            url = getattr(item, "url", None) or getattr(item, "uri", None)
            if url:
                out.append(str(url))
            else:
                out.append(str(item))
    seen: set[str] = set()
    unique: list[str] = []
    for u in out:
        if u not in seen:
            seen.add(u)
            unique.append(u)
    return unique


def _usage_summary(response) -> str:
    parts: list[str] = []
    usage = getattr(response, "usage", None)
    if usage is not None:
        for attr in (
            "input_tokens",
            "output_tokens",
            "reasoning_tokens",
            "total_tokens",
        ):
            val = getattr(usage, attr, None)
            if val is not None:
                parts.append(f"{attr}={val}")
    tool_usage = getattr(response, "server_side_tool_usage", None)
    if tool_usage:
        parts.append(f"tools={tool_usage}")
    return ", ".join(parts)


def _create_chat(client: Client, settings: Settings, tools: list, max_turns: int, **extra):
    create_kwargs: dict = {
        "model": settings.model,
        "tools": tools,
        "include": ["verbose_streaming"],
        **extra,
    }
    try:
        return client.chat.create(**create_kwargs, max_turns=max_turns)
    except TypeError:
        return client.chat.create(**create_kwargs)


def _stream_chat(
    chat,
    *,
    console: Console,
    tool_calls_seen: list[str],
    status: ProgressCallback,
    show_content: bool = True,
):
    """Stream one chat turn; return final response object."""
    is_thinking = True
    response = None

    for response, chunk in chat.stream():
        for tool_call in getattr(chunk, "tool_calls", None) or []:
            fn = getattr(tool_call, "function", None)
            name = getattr(fn, "name", None) or getattr(tool_call, "name", "tool")
            args = getattr(fn, "arguments", None) or ""
            label = f"{name}({args})" if args else str(name)
            if label not in tool_calls_seen:
                tool_calls_seen.append(label)
            display_args = scrub_secrets(str(args) if args is not None else "")
            display_args = (
                (display_args[:120] + "…") if len(display_args) > 120 else display_args
            )
            # Tool names are controlled by the SDK; still strip control chars
            safe_name = scrub_secrets(str(name))[:64]
            console.print(f"[yellow]→ tool[/yellow] [bold]{safe_name}[/bold] {display_args}")

        usage = getattr(response, "usage", None)
        reasoning = getattr(usage, "reasoning_tokens", None) if usage else None
        if reasoning and is_thinking:
            status(f"Reasoning… ({reasoning} tokens)")

        if getattr(chunk, "content", None) and is_thinking:
            if show_content:
                console.print("\n[green bold]Drafting…[/green bold]\n")
            is_thinking = False

        if show_content and getattr(chunk, "content", None) and not is_thinking:
            console.print(chunk.content, end="", highlight=False, markup=False)

    if response is None:
        raise RuntimeError("No response received from the model.")
    if show_content:
        console.print()
    return response


def run_intelligence_agent(
    settings: Settings,
    window: TimeWindow,
    window_mode: str = "both",
    focus: str | None = None,
    extra_instructions: str | None = None,
    include_internal_sources: bool = False,
    deep: bool = False,
    max_turns_override: int | None = None,
    console: Console | None = None,
    on_status: ProgressCallback | None = None,
) -> AgentResult:
    """
    Run the full CISO research + brief generation session.

    Standard: single agentic pass with tools.
    Deep: higher max_turns + deeper prompts + optional gap-fill second pass.
    """
    console = console or Console(stderr=True)

    def status(msg: str) -> None:
        if on_status:
            on_status(msg)
        else:
            console.print(f"[dim]{msg}[/dim]")

    max_turns = resolve_max_turns(
        settings, deep=deep, max_turns_override=max_turns_override
    )
    depth_label = "deep" if deep else "standard"

    client = Client(api_key=settings.api_key)

    x_from = datetime.combine(window.month_start, datetime.min.time())
    x_to = datetime.combine(window.as_of, datetime.max.time())

    tools = [
        web_search(enable_image_understanding=False),
        x_search(from_date=x_from, to_date=x_to),
        code_execution(),
    ]

    # Deep mode keeps remote conversation state so we can gap-fill in a second turn.
    chat = _create_chat(
        client,
        settings,
        tools,
        max_turns,
        store_messages=True if deep else False,
    )

    chat.append(system(SYSTEM_CHARTER))
    user_prompt = build_user_prompt(
        window=window,
        window_mode=window_mode,
        focus=focus,
        extra_instructions=extra_instructions,
        deep=deep,
    )
    chat.append(user(user_prompt))

    console.print(
        Panel.fit(
            f"[bold]CISO Advisory Agent[/bold]\n"
            f"Model: [cyan]{settings.model}[/cyan]\n"
            f"Depth: [cyan]{depth_label}[/cyan] · Max turns: [cyan]{max_turns}[/cyan]\n"
            f"As-of: [cyan]{window.as_of_iso}[/cyan] · Window: [cyan]{window_mode}[/cyan]\n"
            f"Tools: web_search · x_search · code_execution"
            + ("\n[bold]Deep:[/bold] multi-pass gap-fill enabled" if deep else ""),
            border_style="cyan",
            title="Intelligence Collection",
        )
    )

    tool_calls_seen: list[str] = []
    citations: list[str] = []
    usage_bits: list[str] = []

    status(
        "Starting multi-source research"
        + (" (DEEP — this can take significantly longer)…" if deep else " (this may take several minutes)…")
    )

    # Phase 1: primary collection + draft (or research-heavy draft)
    response = _stream_chat(
        chat,
        console=console,
        tool_calls_seen=tool_calls_seen,
        status=status,
        show_content=not deep,  # in deep mode, prefer showing final gap-fill brief
    )
    citations.extend(_collect_citations(response))
    u1 = _usage_summary(response)
    if u1:
        usage_bits.append(f"pass1: {u1}")
        status(f"Pass 1 usage: {u1}")

    markdown_body = _extract_text(response)

    # Phase 2 (deep only): gap-fill with tools, continue conversation
    if deep:
        status("DEEP pass 2: gap-fill research and final brief…")
        try:
            chat2 = _create_chat(
                client,
                settings,
                tools,
                max_turns,
                store_messages=True,
                previous_response_id=response.id,
            )
            chat2.append(user(build_deep_gapfill_prompt()))
            response = _stream_chat(
                chat2,
                console=console,
                tool_calls_seen=tool_calls_seen,
                status=status,
                show_content=True,
            )
            citations.extend(_collect_citations(response))
            u2 = _usage_summary(response)
            if u2:
                usage_bits.append(f"pass2: {u2}")
                status(f"Pass 2 usage: {u2}")
            final_text = _extract_text(response)
            if final_text:
                markdown_body = final_text
        except Exception as exc:  # noqa: BLE001
            # Fall back to pass-1 brief if gap-fill cannot continue state
            status(f"Deep gap-fill fallback (using pass-1 brief): {exc}")
            if markdown_body:
                console.print("\n[green bold]Using first-pass brief…[/green bold]\n")
                console.print(markdown_body, highlight=False, markup=False)
                console.print()

    if not markdown_body:
        raise RuntimeError(
            "Model returned an empty brief. Check API key, model access, and tool availability."
        )

    # Never persist or return credential-like strings that the model may echo
    markdown_body = scrub_secrets(markdown_body)

    # De-dupe citations; only allow http(s) URLs in internal inventories
    seen_c: set[str] = set()
    unique_citations: list[str] = []
    for c in citations:
        c = scrub_secrets(str(c).strip())
        if not (c.startswith("https://") or c.startswith("http://")):
            continue
        if c not in seen_c:
            seen_c.add(c)
            unique_citations.append(c)

    status(f"Tool invocations observed: {len(tool_calls_seen)}")

    internal_md: str | None = None
    if include_internal_sources:
        status("Generating internal source inventory…")
        try:
            follow = _create_chat(
                client,
                settings,
                tools,
                max(16, max_turns // 2),
                store_messages=True,
                previous_response_id=response.id,
            )
            follow.append(user(build_internal_sources_prompt()))
        except TypeError:
            follow = _create_chat(client, settings, [], max_turns)
            follow.append(system(SYSTEM_CHARTER))
            follow.append(
                user(
                    "Here is the brief you produced:\n\n"
                    + markdown_body
                    + "\n\n"
                    + build_internal_sources_prompt()
                    + "\n\nIf you lack exact URLs, list claim themes and mark SOURCE NOT CAPTURED."
                )
            )
        else:
            pass

        internal_parts: list[str] = []
        internal_response = None
        for internal_response, chunk in follow.stream():
            if getattr(chunk, "content", None):
                internal_parts.append(chunk.content)
        if internal_response is not None and not internal_parts:
            internal_md = _extract_text(internal_response) or None
        else:
            internal_md = "".join(internal_parts).strip() or None

        if internal_md:
            internal_md = scrub_secrets(internal_md)

        if unique_citations:
            cite_block = "\n\n## Captured Citation URLs (from tool layer)\n\n" + "\n".join(
                f"- {u}" for u in unique_citations
            )
            internal_md = (internal_md or "# Internal Source Inventory\n") + cite_block

    return AgentResult(
        markdown_body=markdown_body,
        internal_sources_markdown=internal_md,
        model=settings.model,
        as_of_iso=window.as_of_iso,
        window_mode=window_mode,
        focus=focus,
        tool_calls_seen=tool_calls_seen,
        citations=unique_citations,
        usage_summary=" | ".join(usage_bits),
        depth=depth_label,
        max_turns_used=max_turns,
    )
