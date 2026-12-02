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
from textual.timer import Timer
from textual.widget import Widget
from textual.widgets import DataTable, Input, Markdown, Static

from agent.history import (
    KIND_CHAT,
    KIND_SCAN,
    KIND_SUBAGENT,
    STATUS_RUNNING,
    Conversation,
    HistoryStore,
    parse_query,
)
from agent.tui.text import format_approval, format_time, one_line, sanitize
from agent.tui.widgets import (
    Notice,
    SubagentLink,
    Transcript,
    TranscriptBuilder,
    describe,
)

# Keys pressed this soon after an approval prompt appears are ignored: they were
# aimed at whatever was on screen before it (type-ahead, key repeat, a second `y`).
APPROVAL_GRACE_SECONDS = 0.6

# How often an open running scan, or the history list, is re-read from the database.
LIVE_POLL_SECONDS = 1.0
LIST_POLL_SECONDS = 3.0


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
        self.set_interval(LIST_POLL_SECONDS, self._poll)

    def _poll(self) -> None:
        """Pick up new conversations and status changes, keeping the selection."""
        if self.app.screen is not self:
            return
        table = self.query_one(DataTable)
        selected = self._rows[table.cursor_row].id if 0 <= table.cursor_row < len(self._rows) else None
        before = [(row.id, row.status, row.risk, row.title) for row in self._rows]
        self.refresh_rows(only_if_changed=before)
        if selected is not None:
            for index, row in enumerate(self._rows):
                if row.id == selected:
                    table.move_cursor(row=index, scroll=False)
                    break

    def refresh_rows(self, only_if_changed: list[tuple] | None = None) -> None:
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
        if only_if_changed is not None and only_if_changed == [
            (row.id, row.status, row.risk, row.title) for row in rows
        ]:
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
    """A stored conversation, read-only, with links into its sub-agents.

    A conversation that is still running (a scan or sub-agent on a worker) is followed
    live: new events are read from the database every `poll_interval` seconds and
    appended, until its status changes and the report is shown.
    """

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

    def __init__(
        self, store: HistoryStore, conversation: Conversation, *, poll_interval: float = LIVE_POLL_SECONDS
    ) -> None:
        super().__init__()
        self.store = store
        self.conversation = conversation
        self.poll_interval = poll_interval
        self.live = conversation.status == STATUS_RUNNING
        self._builder = TranscriptBuilder(include_system=True, link_subagents=True)
        self._poll_timer: Timer | None = None
        self._polling = False

    def compose(self) -> ComposeResult:
        yield Static(id="title")
        yield Transcript()
        yield Static(id="keys")

    def _refresh_bars(self) -> None:
        title = describe(self.conversation)
        if self.live:
            title += "  ·  ● live"
        self.query_one("#title", Static).update(Content(title))
        keys = "esc back · ↑↓/pgup/pgdn scroll · v expand/collapse tool output · tab to a sub-agent and enter to open it"
        if self.live:
            keys = "end follow new output · " + keys
        self.query_one("#keys", Static).update(Content(keys))

    async def on_mount(self) -> None:
        transcript = self.query_one(Transcript)
        conversation = self.conversation
        widgets = self._builder.feed(self.store.events(conversation.id))
        if conversation.parent_id is not None:
            widgets.insert(0, Notice(f"! sub-agent of conversation #{conversation.parent_id}"))
        if self.live:
            if not widgets:
                widgets.append(Notice("! waiting for the first recorded step…"))
            await transcript.mount_all(widgets)
            transcript.anchor()
            self._poll_timer = self.set_interval(self.poll_interval, self._poll)
        else:
            widgets.extend(self._ending_widgets())
            if not widgets:
                widgets.append(Notice("! nothing was recorded for this conversation"))
            await transcript.mount_all(widgets)
            transcript.scroll_home(animate=False)
            transcript.anchor(False)
        self._refresh_bars()

    def _ending_widgets(self) -> list[Widget]:
        conversation = self.conversation
        widgets: list[Widget] = []
        if conversation.error:
            widgets.append(Notice(f"! {conversation.error}", error=True))
        if conversation.result:
            title = "Report" if conversation.kind == KIND_SCAN else "Result"
            widgets.append(Static(Content(title), classes="report-title"))
            widgets.append(Markdown(sanitize(conversation.result), open_links=False))
        return widgets

    async def _poll(self) -> None:
        """Append whatever the worker recorded since the last poll."""
        if self._polling or not self.live:
            return
        self._polling = True
        try:
            try:
                conversation = self.store.get_conversation(self.conversation.id)
                events_ = self.store.events(self.conversation.id, after=self._builder.last_event_id)
            except Exception as exc:
                self.notify(f"cannot read the conversation: {exc}", severity="error", timeout=5)
                return
            if conversation is None:
                self._stop_following()
                await self.query_one(Transcript).mount(
                    Notice("! this conversation was deleted", error=True)
                )
                return
            widgets = self._builder.feed(events_)
            self.conversation = conversation
            if conversation.status != STATUS_RUNNING:
                self._stop_following()
                widgets.extend(self._ending_widgets())
                widgets.append(Notice(f"! {conversation.kind} ended: {conversation.status}"))
            if widgets:
                await self.query_one(Transcript).mount_all(widgets)
            self._refresh_bars()
        finally:
            self._polling = False

    def _stop_following(self) -> None:
        self.live = False
        if self._poll_timer is not None:
            self._poll_timer.stop()
            self._poll_timer = None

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
        transcript = self.query_one(Transcript)
        if self.live:
            transcript.anchor()
        else:
            transcript.scroll_end(animate=False)
