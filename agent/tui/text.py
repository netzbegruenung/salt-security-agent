"""Turning model and minion output into something safe to put on screen."""

from __future__ import annotations

import json
import unicodedata
from datetime import datetime
from typing import Any


def sanitize(text: str) -> str:
    """Make arbitrary minion or model output safe to draw.

    Tabs become spaces; control, format (including bidi overrides and zero-width
    characters) and unassigned code points become `?`. Newlines survive.
    """
    out = []
    for char in text.replace("\r\n", "\n").replace("\t", "    "):
        if char == "\n":
            out.append(char)
        elif unicodedata.category(char).startswith("C"):
            out.append("?")
        else:
            out.append(char)
    return "".join(out)


def one_line(text: str, limit: int = 120) -> str:
    text = " ".join(sanitize(text).split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def format_arguments(arguments: dict[str, Any], limit: int = 120) -> str:
    parts = []
    for key, value in arguments.items():
        text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=repr)
        parts.append(f"{key}={one_line(text, limit)}")
    return " ".join(parts)


def format_approval(name: str, shown: dict[str, Any]) -> str:
    """The complete call the operator is asked to approve: never truncated.

    Every value is quoted and anything that is not a printable character is shown
    as an escape sequence, so trailing spaces, control characters, and Unicode
    direction overrides cannot make one path look like another.
    """
    lines = [f"{name}"]
    for key, value in shown.items():
        quoted = json.dumps(value, ensure_ascii=False, default=repr)
        escaped = "".join(
            char if char.isprintable() else char.encode("unicode_escape").decode("ascii")
            for char in quoted
        )
        lines.append(f"  {key} = {escaped}")
    return "\n".join(lines)


def format_time(timestamp: float | None) -> str:
    if timestamp is None:
        return "—"
    return datetime.fromtimestamp(timestamp).strftime("%Y-%m-%d %H:%M")


def format_duration(seconds: float) -> str:
    seconds = int(seconds)
    if seconds < 60:
        return f"{seconds}s"
    minutes, seconds = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}m{seconds:02d}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h{minutes:02d}m"
