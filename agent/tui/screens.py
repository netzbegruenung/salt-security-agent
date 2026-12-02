"""Approval dialog, conversation search, and the read-only conversation viewer."""

from __future__ import annotations

import time
from typing import Any

from rich.text import Text
from textual import events, on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.content import Content
from textual.screen import ModalScreen, Screen
from textual.widgets import DataTable, Input, Markdown, Static

from agent.history import (
    KIND_CHAT,
    KIND_SCAN,
    KIND_SUBAGENT,
    Conversation,
    HistoryStore,
    parse_query,
)
from agent.tui.text import format_approval, format_time, one_line, sanitize
from agent.tui.widgets import (
    Notice,
    SubagentLink,
    Transcript,
    describe,
    widgets_from_events,
)

# Keys pressed this soon after an approval prompt appears are ignored: they were
# aimed at whatever was on screen before it (type-ahead, key repeat, a second `y`).
APPROVAL_GRACE_SECONDS = 0.6


class ApprovalScreen(ModalScreen[bool]):
    """Ask about one gated tool call. Only `y` approves; any other key denies.

    The dialog has nothing focusable, so every key comes here first and no binding
    (tab, arrows, enter) can act on it. Pasted text and clicks never answer it.
    """

    DEFAULT_CSS = """
    ApprovalScreen { align: center middle; }
    ApprovalScreen #dialog {
        width: 90%; max-width: 120; height: auto; max-height: 80%;
        border: thick $error; background: $surface; padding: 1 2;
    }
    ApprovalScreen #call { height: auto; max-height: 30; margin: 1 0; }
    ApprovalScreen #call Static { color: $text; text-style: bold; }
    ApprovalScreen #question { color: $error; text-style: bold; }
    ApprovalScreen #question.waiting { color: $text-muted; }
    """

    def __init__(self, name: str, shown: dict[str, Any], grace: float = APPROVAL_GRACE_SECONDS) -> None:
        super().__init__()
        self.tool_name = name
        self.shown = shown
        self.grace = grace
        self._shown_at = float("inf")

    def compose(self) -> ComposeResult:
        with Vertical(id="dialog"):
            yield Static(Content("APPROVAL REQUIRED — this call reads file content from the minion"))
            with VerticalScroll(id="call", can_focus=False):
                yield Static(Content(format_approval(self.tool_name, self.shown)), markup=False)
            yield Static(
                Content(f"approve the {self.tool_name} call shown above?  y = approve · any other key = deny"),
                id="question",
                classes="waiting",
            )

    def on_mount(self) -> None:
        self._shown_at = time.monotonic()
        if self.grace > 0:
            self.set_timer(self.grace, self._ready)
        else:
            self._ready()

    def _ready(self) -> None:
        self.query_one("#question").remove_class("waiting")

    async def _on_key(self, event: events.Key) -> None:
        event.stop()
        event.prevent_default()
        if time.monotonic() - self._shown_at < self.grace:
            return
        self.dismiss(event.key in ("y", "Y", "shift+y") and event.character in ("y", "Y"))

    def _on_paste(self, event: events.Paste) -> None:
        event.stop()
        event.prevent_default()

    def deny(self) -> None:
        self.dismiss(False)


KIND_CYCLE: list[tuple[str, tuple[str, ...]]] = [
    ("chats + scans", (KIND_CHAT, KIND_SCAN)),
    ("chats", (KIND_CHAT,)),
    ("scans", (KIND_SCAN,)),
    ("sub-agents", (KIND_SUBAGENT,)),
    ("everything", ()),
]

SEARCH_HELP = (
    "type to filter: minion name parts · today · yesterday · 30m 24h 7d 2w · "
    "2026-11-30 · 2026-11-01..2026-11-15 · kind:chat"
)


class HistoryScreen(Screen[int | None]):
    """Search past conversations by minion and time. Dismisses with the chosen id."""

    DEFAULT_CSS = """
    HistoryScreen { layout: vertical; }
    HistoryScreen #title { background: $primary; color: $text; padding: 0 1; text-style: bold; }
    HistoryScreen Input { margin: 1 1 0 1; }
    HistoryScreen #filters { padding: 0 2; color: $text-muted; }
    HistoryScreen DataTable { height: 1fr; margin: 0 1; }
    HistoryScreen #keys { padding: 0 1; color: $text-muted; background: $panel; }
    """

    BINDINGS = [
        Binding("tab", "cycle_kind", "kind", priority=True),
        Binding("escape", "close", "close"),
        Binding("down", "move(1)", show=False),
        Binding("up", "move(-1)", show=False),
        Binding("pagedown", "move(10)", show=False),
        Binding("pageup", "move(-10)", show=False),
    ]

    def __init__(self, store: HistoryStore, query: str = "", *, standalone: bool = False) -> None:
        super().__init__()
        self.store = store
        self.initial_query = query
        self.standalone = standalone
        self._kind_index = 0
        self._rows: list[Conversation] = []

    def compose(self) -> ComposeResult:
        yield Static(Content("Conversation history"), id="title")
        yield Input(value=self.initial_query, placeholder="web-01 7d", id="query")
        yield Static(id="filters")
        yield DataTable(cursor_type="row", zebra_stripes=True)
        yield Static(
            Content(
                "enter open (chats resume, scans open read-only) · ↑↓ select · tab kind · esc "
                + ("quit" if self.standalone else "back")
            ),
            id="keys",
        )

    def on_mount(self) -> None:
        table = self.query_one(DataTable)
        table.add_columns("when", "kind", "minion", "status", "risk", "title")
        self.query_one(Input).focus()
        self.refresh_rows()

    def refresh_rows(self) -> None:
        text = self.query_one(Input).value
        query = parse_query(text)
        label, kinds = KIND_CYCLE[self._kind_index]
        if not query.kinds:
            query.kinds = kinds
        else:
            label = query.kinds[0]
        try:
            rows = self.store.search(query)
        except Exception as exc:
            self.query_one("#filters", Static).update(Content(f"search failed: {exc}"))
            return
        self._rows = rows
        table = self.query_one(DataTable)
        table.clear()
        for row in rows:
            table.add_row(
                Text(format_time(row.started_at)),
                Text(row.kind),
                Text(sanitize(row.minion)),
                Text(row.status, style="red" if row.status == "failed" else ""),
                Text(sanitize(row.risk or "")),
                Text(one_line(row.title or "", 100)),
                key=str(row.id),
            )
        status = f"{len(rows)} conversation(s) · showing {label}"
        if len(rows) >= 500:
            status += " (first 500; narrow the search)"
        if query.errors:
            status += " · " + "; ".join(query.errors)
        status += "\n" + SEARCH_HELP
        self.query_one("#filters", Static).update(Content(status))

    @on(Input.Changed)
    def _changed(self) -> None:
        self.refresh_rows()

    @on(Input.Submitted)
    def _submitted(self) -> None:
        self._open_selected()

    @on(DataTable.RowSelected)
    def _row_selected(self) -> None:
        self._open_selected()

    def _open_selected(self) -> None:
        table = self.query_one(DataTable)
        if not self._rows or table.cursor_row < 0 or table.cursor_row >= len(self._rows):
            return
        self.dismiss(self._rows[table.cursor_row].id)

    def action_move(self, delta: int) -> None:
        table = self.query_one(DataTable)
        if self._rows:
            table.move_cursor(row=max(0, min(len(self._rows) - 1, table.cursor_row + delta)))

    def action_cycle_kind(self) -> None:
        self._kind_index = (self._kind_index + 1) % len(KIND_CYCLE)
        self.refresh_rows()

    def action_close(self) -> None:
        self.dismiss(None)

    def interrupt(self) -> None:
        self.dismiss(None)


class ViewerScreen(Screen[None]):
    """A stored conversation, read-only, with links into its sub-agents."""

    DEFAULT_CSS = """
    ViewerScreen #title { background: $primary; color: $text; padding: 0 1; text-style: bold; }
    ViewerScreen #keys { padding: 0 1; color: $text-muted; background: $panel; }
    ViewerScreen .report-title { margin-top: 1; text-style: bold reverse; padding: 0 1; }
    """

    BINDINGS = [
        Binding("escape,q", "close", "back"),
        Binding("ctrl+o,v", "toggle_folds", "expand/collapse tool output"),
        Binding("down,j", "scroll(1)", show=False),
        Binding("up,k", "scroll(-1)", show=False),
        Binding("pagedown,space", "page(1)", show=False),
        Binding("pageup,b", "page(-1)", show=False),
        Binding("home,g", "home", show=False),
        Binding("end,G", "end", show=False),
    ]

    def __init__(self, store: HistoryStore, conversation: Conversation) -> None:
        super().__init__()
        self.store = store
        self.conversation = conversation

    def compose(self) -> ComposeResult:
        yield Static(Content(describe(self.conversation)), id="title")
        yield Transcript()
        yield Static(
            Content(
                "esc back · ↑↓/pgup/pgdn scroll · v expand/collapse tool output · "
                "tab to a sub-agent and enter to open it"
            ),
            id="keys",
        )

    async def on_mount(self) -> None:
        transcript = self.query_one(Transcript)
        conversation = self.conversation
        widgets = widgets_from_events(
            self.store.events(conversation.id), include_system=True, link_subagents=True
        )
        if conversation.parent_id is not None:
            widgets.insert(0, Notice(f"! sub-agent of conversation #{conversation.parent_id}"))
        if conversation.error:
            widgets.append(Notice(f"! {conversation.error}", error=True))
        if conversation.result:
            title = "Report" if conversation.kind == KIND_SCAN else "Result"
            widgets.append(Static(Content(title), classes="report-title"))
            widgets.append(Markdown(sanitize(conversation.result), open_links=False))
        if not widgets:
            widgets.append(Notice("! nothing was recorded for this conversation"))
        await transcript.mount_all(widgets)
        transcript.scroll_home(animate=False)
        transcript.anchor(False)

    @on(SubagentLink.Open)
    def _open_subagent(self, event: SubagentLink.Open) -> None:
        child = self.store.get_conversation(event.conversation_id)
        if child is None:
            self.notify("that sub-agent conversation no longer exists", severity="error")
            return
        self.app.push_screen(ViewerScreen(self.store, child))

    def action_close(self) -> None:
        self.dismiss(None)

    def interrupt(self) -> None:
        self.dismiss(None)

    def action_toggle_folds(self) -> None:
        self.query_one(Transcript).toggle_all()

    def action_scroll(self, delta: int) -> None:
        self.query_one(Transcript).scroll_relative(y=delta, animate=False)

    def action_page(self, direction: int) -> None:
        transcript = self.query_one(Transcript)
        if direction > 0:
            transcript.scroll_page_down(animate=False)
        else:
            transcript.scroll_page_up(animate=False)

    def action_home(self) -> None:
        self.query_one(Transcript).scroll_home(animate=False)

    def action_end(self) -> None:
        self.query_one(Transcript).scroll_end(animate=False)
