"""Transcript widgets shared by the live chat and the read-only viewer.

Everything that can carry minion- or model-derived text is rendered as literal
`Content`: never as console markup, which would let `[...]` in a file name restyle
the screen or forge a line of UI.
"""

from __future__ import annotations

import json
from typing import Any

from textual import events
from textual.containers import Vertical, VerticalScroll
from textual.content import Content
from textual.message import Message
from textual.reactive import reactive
from textual.widget import Widget
from textual.widgets import Markdown, Static

from agent.history import Conversation, Event, unwrap_untrusted
from agent.tui.text import format_approval, format_arguments, format_time, one_line, sanitize

LONG_USER_MESSAGE_LINES = 15
LONG_USER_MESSAGE_CHARS = 1500


def literal(text: str) -> Content:
    return Content(sanitize(text))


class UserMessage(Static):
    DEFAULT_CSS = "UserMessage { color: $accent; text-style: bold; }"

    def __init__(self, text: str) -> None:
        super().__init__(literal(text), markup=False)


class AssistantMessage(Markdown):
    """Model prose, rendered as Markdown. Links are never opened."""

    DEFAULT_CSS = "AssistantMessage { margin: 0; padding: 0; background: transparent; }"

    def __init__(self, text: str = "") -> None:
        super().__init__(sanitize(text), open_links=False)
        self.raw = text

    def append_text(self, chunk: str):
        self.raw += chunk
        return self.append(sanitize(chunk))


class Notice(Static):
    DEFAULT_CSS = """
    Notice { color: $text-muted; }
    Notice.error { color: $error; }
    """

    def __init__(self, text: str, *, error: bool = False) -> None:
        super().__init__(literal(text), markup=False, classes="error" if error else "")


class FoldHeader(Static):
    class Clicked(Message):
        pass

    def on_click(self, event: events.Click) -> None:
        event.stop()
        self.post_message(self.Clicked())


class Foldable(Vertical):
    """A one-line header that expands to show a body. Click the header to toggle."""

    DEFAULT_CSS = """
    Foldable { height: auto; }
    Foldable .fold-header { color: $text-muted; }
    Foldable .fold-header:hover { background: $boost; }
    Foldable .fold-body { color: $text-muted; padding-left: 2; }
    Foldable.tool .fold-header { color: $warning; }
    Foldable.tool.pending .fold-header { color: $warning-darken-2; }
    Foldable.tool.failed .fold-header { color: $error; }
    """

    expanded: reactive[bool] = reactive(False)

    def __init__(self, title: str, body: str = "", *, expanded: bool = False, classes: str = "") -> None:
        super().__init__(classes=classes)
        self._title = title
        self._suffix = ""
        self._body = body
        self._header = FoldHeader(classes="fold-header", markup=False)
        self._body_widget = Static(classes="fold-body", markup=False)
        self.set_reactive(Foldable.expanded, expanded)

    def compose(self):
        yield self._header
        yield self._body_widget

    def on_mount(self) -> None:
        self._refresh_parts()

    def on_fold_header_clicked(self, event: FoldHeader.Clicked) -> None:
        event.stop()
        self.expanded = not self.expanded

    def watch_expanded(self, expanded: bool) -> None:
        self._refresh_parts()

    def set_body(self, body: str, suffix: str = "") -> None:
        self._body = body
        self._suffix = suffix
        if self.is_mounted:
            self._refresh_parts()

    def _refresh_parts(self) -> None:
        symbol = "▼" if self.expanded else "▶"
        self._header.update(Content(f"{symbol} {one_line(self._title, 200)}{self._suffix}"))
        self._body_widget.update(literal(self._body) if self._body else Content(""))
        self._body_widget.display = self.expanded and bool(self._body)


class ToolCall(Foldable):
    """One tool call; its output arrives later and stays folded until asked for."""

    def __init__(self, name: str, arguments: dict[str, Any] | str, call_id: str = "") -> None:
        if isinstance(arguments, str):
            try:
                parsed = json.loads(arguments or "{}")
            except json.JSONDecodeError:
                parsed = {"arguments": arguments}
            arguments = parsed if isinstance(parsed, dict) else {"arguments": arguments}
        super().__init__(f"{name} {format_arguments(arguments)}".rstrip(), classes="tool pending")
        self.tool_name = name
        self.call_id = call_id
        self.has_result = False
        self._suffix = "  …"

    def set_result(self, result: str, *, failed: bool = False) -> None:
        self.has_result = True
        lines = result.count("\n") + 1 if result else 0
        if failed:
            first = one_line(result.split("\n", 1)[0], 80) if result else "failed"
            suffix = f"  ✗ {first}"
        else:
            suffix = f"  · {lines} line{'s' if lines != 1 else ''}"
        self.remove_class("pending")
        self.set_class(failed, "failed")
        self.set_body(result, suffix)


class ApprovalRecord(Static):
    DEFAULT_CSS = """
    ApprovalRecord.approved { color: $success; }
    ApprovalRecord.denied { color: $error; }
    """

    def __init__(self, name: str, shown: dict[str, Any], approved: bool) -> None:
        verdict = "APPROVED" if approved else "DENIED"
        text = f"{verdict}: {format_approval(name, shown)}"
        super().__init__(Content(text), markup=False, classes="approval " + verdict.lower())


class SubagentLink(Static):
    """Click (or focus and press enter) to open the sub-agent's conversation."""

    DEFAULT_CSS = """
    SubagentLink { color: $accent; }
    SubagentLink:hover, SubagentLink:focus { background: $boost; text-style: bold; }
    """

    can_focus = True

    class Open(Message):
        def __init__(self, conversation_id: int) -> None:
            super().__init__()
            self.conversation_id = conversation_id

    def __init__(self, conversation_id: int, title: str) -> None:
        super().__init__(
            Content(f"↳ sub-agent {one_line(title, 150)}  (#{conversation_id}, enter to open)"),
            markup=False,
            classes="subagent",
        )
        self.conversation_id = conversation_id

    def on_click(self) -> None:
        self.post_message(self.Open(self.conversation_id))

    def on_key(self, event: events.Key) -> None:
        if event.key == "enter":
            event.stop()
            self.post_message(self.Open(self.conversation_id))


class Transcript(VerticalScroll):
    """Scrolls with new content while the operator is at the bottom."""

    DEFAULT_CSS = """
    Transcript { height: 1fr; padding: 0 1; }
    Transcript > * { margin-bottom: 1; }
    Transcript > Foldable.tool { margin-bottom: 0; }
    """

    can_focus = False

    def on_mount(self) -> None:
        self.anchor()

    def folds(self) -> list[Foldable]:
        return list(self.query(Foldable))

    def set_all_expanded(self, expanded: bool) -> None:
        for fold in self.folds():
            fold.expanded = expanded

    def toggle_all(self) -> bool:
        folds = self.folds()
        expand = not any(fold.expanded for fold in folds)
        for fold in folds:
            fold.expanded = expand
        return expand


def prompt_text(text: str) -> str:
    return "› " + text.replace("\n", "\n  ")


def _user_widget(text: str) -> Widget:
    if text.count("\n") >= LONG_USER_MESSAGE_LINES or len(text) > LONG_USER_MESSAGE_CHARS:
        first = text.strip().split("\n", 1)[0]
        lines = text.count("\n") + 1
        fold = Foldable(f"› {first}", text, classes="user-long")
        fold._suffix = f"  · {lines} lines"
        return fold
    return UserMessage(prompt_text(text))


class TranscriptBuilder:
    """Turns stored events into widgets, batch by batch.

    Remembers tool calls still waiting for their result, so a live conversation can be
    fed whatever was recorded since the last batch.
    """

    def __init__(self, *, include_system: bool, link_subagents: bool) -> None:
        self.include_system = include_system
        self.link_subagents = link_subagents
        self.last_event_id = 0
        self._calls: dict[str, ToolCall] = {}

    def feed(self, events_: list[Event]) -> list[Widget]:
        """New widgets for `events_`. Results of earlier calls update those widgets in place."""
        widgets: list[Widget] = []
        for event in events_:
            self.last_event_id = max(self.last_event_id, event.id)
            self._add(event, widgets)
        return widgets

    def _add(self, event: Event, widgets: list[Widget]) -> None:
        include_system = self.include_system
        link_subagents = self.link_subagents
        calls = self._calls
        data = event.data
        if event.type == "message":
            message = data.get("message") or {}
            meta = data.get("meta") or {}
            role = message.get("role")
            content = message.get("content") or ""
            if not isinstance(content, str):
                content = json.dumps(content, ensure_ascii=False)
            if role == "system":
                if include_system:
                    widgets.append(Foldable("system prompt", content, classes="system"))
            elif role == "user":
                if meta.get("auto"):
                    # Written by the chat loop itself; the notice before it says what happened.
                    return
                if content.startswith("# Investigation So Far (Compacted)"):
                    widgets.append(Foldable("context compacted — summary", content, classes="system"))
                else:
                    widgets.append(_user_widget(content))
            elif role == "assistant":
                if content.strip():
                    widgets.append(AssistantMessage(content))
                for tool_call in message.get("tool_calls") or []:
                    function = tool_call.get("function") or {}
                    widget = ToolCall(
                        function.get("name") or "<unnamed>",
                        function.get("arguments") or "{}",
                        tool_call.get("id", ""),
                    )
                    calls[widget.call_id] = widget
                    widgets.append(widget)
            elif role == "tool":
                text, _ = unwrap_untrusted(content)
                widget = calls.pop(message.get("tool_call_id", ""), None)
                if widget is None:
                    widget = ToolCall(meta.get("tool") or "<tool>", {})
                    widgets.append(widget)
                widget.set_result(text, failed=bool(meta.get("failed")))
        elif event.type == "approval":
            widgets.append(
                ApprovalRecord(data.get("tool", "?"), data.get("shown") or {}, bool(data.get("approved")))
            )
        elif event.type == "notice":
            text = data.get("text", "")
            widgets.append(Notice(f"! {text}", error=text.startswith("Error")))
        elif event.type == "compaction":
            widgets.append(Notice(f"! history compacted to {len(data.get('messages') or [])} messages"))
        elif event.type == "subagent" and link_subagents:
            widgets.append(SubagentLink(int(data["conversation_id"]), data.get("title", "")))


def widgets_from_events(
    events_: list[Event],
    *,
    include_system: bool,
    link_subagents: bool,
) -> list[Widget]:
    """Rebuild a transcript from the stored log."""
    return TranscriptBuilder(include_system=include_system, link_subagents=link_subagents).feed(events_)


def describe(conversation: Conversation) -> str:
    parts = [
        f"#{conversation.id}",
        conversation.kind,
        conversation.minion,
        format_time(conversation.started_at),
        conversation.status,
    ]
    if conversation.risk:
        parts.append(f"risk: {conversation.risk}")
    if conversation.model:
        parts.append(conversation.model)
    return "  ·  ".join(sanitize(part) for part in parts)
