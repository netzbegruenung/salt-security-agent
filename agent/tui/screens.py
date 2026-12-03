"""Approval dialog, conversation search, and the read-only conversation viewer."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable

from rich.text import Text
from textual import events, on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.content import Content
from textual.screen import ModalScreen, Screen
from textual.timer import Timer
from textual.widget import Widget
from textual.widgets import DataTable, Input, Markdown, OptionList, Static
from textual.widgets.option_list import Option

from agent.history import (
    KIND_CHAT,
    KIND_SCAN,
    KIND_SUBAGENT,
    STATUS_OPEN,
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


class ConfirmDeleteScreen(ModalScreen[bool]):
    """Ask before deleting a conversation. Only `y` confirms; any other key cancels."""

    DEFAULT_CSS = """
    ConfirmDeleteScreen { align: center middle; }
    ConfirmDeleteScreen #dialog {
        width: 90%; max-width: 100; height: auto;
        border: thick $error; background: $surface; padding: 1 2;
    }
    ConfirmDeleteScreen #what { margin: 1 0; color: $text; text-style: bold; }
    ConfirmDeleteScreen #warning { color: $warning; }
    ConfirmDeleteScreen #question { color: $error; text-style: bold; }
    ConfirmDeleteScreen #question.waiting { color: $text-muted; }
    """

    def __init__(self, conversation: Conversation, grace: float = APPROVAL_GRACE_SECONDS) -> None:
        super().__init__()
        self.conversation = conversation
        self.grace = grace
        self._shown_at = float("inf")

    def compose(self) -> ComposeResult:
        conversation = self.conversation
        with Vertical(id="dialog"):
            yield Static(Content(f"DELETE {conversation.kind.upper()} #{conversation.id}"))
            yield Static(Content(describe(conversation)), id="what", markup=False)
            notes = ["Its full transcript and all of its sub-agents are deleted for good."]
            if conversation.status in (STATUS_RUNNING, STATUS_OPEN):
                notes.append(
                    f"It is still marked {conversation.status}: if it is in use elsewhere, "
                    "nothing more of it will be recorded."
                )
            yield Static(Content("\n".join(notes)), id="warning")
            yield Static(Content("delete it?  y = delete · any other key = keep"), id="question", classes="waiting")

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
        self.dismiss(event.character in ("y", "Y"))

    def _on_paste(self, event: events.Paste) -> None:
        event.stop()
        event.prevent_default()

    def interrupt(self) -> None:
        self.dismiss(False)


@dataclass(frozen=True)
class NewTarget:
    """What to start: one minion, or every accepted minion when `minion` is None (scans only)."""

    minion: str | None


class NewConversationScreen(ModalScreen[NewTarget | None]):
    """Pick the minion for a new chat or scan.

    The accepted minions are loaded on a thread through `list_minions`; without it, or
    if that fails, a typed minion ID is used as is (it is still checked when started).
    """

    DEFAULT_CSS = """
    NewConversationScreen { align: center middle; }
    NewConversationScreen #dialog {
        width: 90%; max-width: 80; height: 80%;
        border: thick $primary; background: $surface; padding: 0 1;
    }
    NewConversationScreen #title { text-style: bold; }
    NewConversationScreen #status { color: $text-muted; }
    NewConversationScreen OptionList { height: 1fr; }
    NewConversationScreen #keys { color: $text-muted; }
    """

    BINDINGS = [
        Binding("escape", "close", "cancel"),
        Binding("down", "move(1)", show=False, priority=True),
        Binding("up", "move(-1)", show=False, priority=True),
        Binding("pagedown", "move(10)", show=False, priority=True),
        Binding("pageup", "move(-10)", show=False, priority=True),
    ]

    def __init__(
        self,
        kind: str,
        list_minions: Callable[[], list[str]] | None,
        query: str = "",
    ) -> None:
        super().__init__()
        self.kind = kind
        self.list_minions = list_minions
        self.initial_query = query
        self.minions: list[str] | None = None
        self._error: str | None = None
        self._shown: list[NewTarget] = []

    def compose(self) -> ComposeResult:
        with Vertical(id="dialog"):
            yield Static(Content(f"New {self.kind}"), id="title")
            yield Input(value=self.initial_query, placeholder="minion ID", id="minion")
            yield Static(id="status")
            yield OptionList()
            yield Static(Content(f"enter start {self.kind} · ↑↓ select · esc cancel"), id="keys")

    def on_mount(self) -> None:
        self.query_one(Input).focus()
        self.refresh_options()
        if self.list_minions is not None:
            self.run_worker(self._load, thread=True)

    def _load(self) -> None:
        assert self.list_minions is not None
        try:
            minions, error = sorted(self.list_minions()), None
        except Exception as exc:
            minions, error = None, f"cannot list minions: {exc}"
        self.app.call_from_thread(self._loaded, minions, error)

    def _loaded(self, minions: list[str] | None, error: str | None) -> None:
        self.minions = minions
        self._error = error
        self.refresh_options()

    def refresh_options(self) -> None:
        text = self.query_one(Input).value.strip()
        terms = text.lower().split()
        matches = [m for m in self.minions or [] if all(term in m.lower() for term in terms)]
        shown = [NewTarget(m) for m in matches]
        if self.minions is None and text and " " not in text:
            shown.append(NewTarget(text))
        # Last and never preselected, so a hasty enter cannot scan everything.
        if self.kind == KIND_SCAN and not terms:
            shown.append(NewTarget(None))
        self._shown = shown

        options = self.query_one(OptionList)
        options.clear_options()
        options.add_options(
            Option(Text("all accepted minions", style="bold") if t.minion is None else Text(sanitize(t.minion)))
            for t in shown
        )
        exact = next((i for i, t in enumerate(shown) if t.minion == text), None)
        if exact is not None:
            options.highlighted = exact
        elif shown and shown[0].minion is not None:
            options.highlighted = 0

        if self._error:
            status = f"{self._error} · type a minion ID"
        elif self.list_minions is None:
            status = "salt-key check is off · type a minion ID"
        elif self.minions is None:
            status = "loading minions…"
        else:
            status = f"{len(matches)} of {len(self.minions)} accepted minion(s)"
        self.query_one("#status", Static).update(Content(status))

    @on(Input.Changed)
    def _changed(self) -> None:
        self.refresh_options()

    @on(Input.Submitted)
    def _submitted(self) -> None:
        self._pick(self.query_one(OptionList).highlighted)

    @on(OptionList.OptionSelected)
    def _selected(self, event: OptionList.OptionSelected) -> None:
        self._pick(event.option_index)

    def _pick(self, index: int | None) -> None:
        if index is None or not 0 <= index < len(self._shown):
            return
        self.dismiss(self._shown[index])

    def action_move(self, delta: int) -> None:
        options = self.query_one(OptionList)
        if not self._shown:
            return
        if options.highlighted is None:
            options.highlighted = 0 if delta > 0 else len(self._shown) - 1
        else:
            options.highlighted = max(0, min(len(self._shown) - 1, options.highlighted + delta))

    def action_close(self) -> None:
        self.dismiss(None)

    def interrupt(self) -> None:
        self.dismiss(None)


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
        Binding("ctrl+n", "new('chat')", "new chat", priority=True),
        Binding("ctrl+s", "new('scan')", "new scan", priority=True),
        Binding("ctrl+d", "delete", "delete", priority=True),
        Binding("ctrl+r", "resume", "resume scan", priority=True),
        Binding("escape", "close", "close"),
        Binding("down", "move(1)", show=False),
        Binding("up", "move(-1)", show=False),
        Binding("pagedown", "move(10)", show=False),
        Binding("pageup", "move(-10)", show=False),
    ]

    def __init__(
        self,
        store: HistoryStore,
        query: str = "",
        *,
        standalone: bool = False,
        current_id: int | None = None,
        resume_scan: Callable[[Conversation], str] | None = None,
    ) -> None:
        super().__init__()
        self.store = store
        self.initial_query = query
        self.standalone = standalone
        # The chat open behind this list; deleting it would pull the floor from under it.
        self.current_id = current_id
        # Asks a worker to continue a stuck scan; returns a status line or raises. Blocks.
        self.resume_scan = resume_scan
        self._resuming: set[int] = set()
        self._kind_index = 0
        self._rows: list[Conversation] = []

    def compose(self) -> ComposeResult:
        yield Static(Content("Conversations"), id="title")
        yield Input(value=self.initial_query, placeholder="web-01 7d", id="query")
        yield Static(id="filters")
        yield DataTable(cursor_type="row", zebra_stripes=True)
        yield Static(
            Content(
                "enter open · ↑↓ select · tab kind · ctrl+n new chat · ctrl+s new scan · "
                "ctrl+r resume scan · ctrl+d delete · esc "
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

    def action_new(self, kind: str) -> None:
        query = " ".join(parse_query(self.query_one(Input).value).minion_terms)
        self.app.new_conversation(kind, query)  # type: ignore[attr-defined]

    def action_delete(self) -> None:
        table = self.query_one(DataTable)
        if not self._rows or not 0 <= table.cursor_row < len(self._rows):
            return
        conversation = self._rows[table.cursor_row]
        if conversation.id == self.current_id:
            self.notify("this chat is open right now; leave it before deleting it", severity="warning")
            return
        self.app.push_screen(
            ConfirmDeleteScreen(conversation),
            lambda confirmed: self._delete(conversation.id, table.cursor_row) if confirmed else None,
        )

    def action_resume(self) -> None:
        table = self.query_one(DataTable)
        if not self._rows or not 0 <= table.cursor_row < len(self._rows):
            return
        conversation = self._rows[table.cursor_row]
        if conversation.kind != KIND_SCAN or conversation.status != STATUS_RUNNING:
            self.notify("only scans still marked running can be resumed", severity="warning")
            return
        if self.resume_scan is None:
            self.notify("resuming scans is not available here", severity="error")
            return
        if conversation.id in self._resuming:
            return
        self._resuming.add(conversation.id)
        self.notify(f"checking whether scan #{conversation.id} is still running…", timeout=3)
        self.run_worker(lambda: self._request_resume(conversation), thread=True)

    def _request_resume(self, conversation: Conversation) -> None:
        assert self.resume_scan is not None
        try:
            message, severity = self.resume_scan(conversation), "information"
        except Exception as exc:
            message, severity = f"cannot resume scan #{conversation.id}: {exc}", "error"
        self.app.call_from_thread(self._resume_done, conversation.id, message, severity)

    def _resume_done(self, conversation_id: int, message: str, severity: str) -> None:
        self._resuming.discard(conversation_id)
        self.notify(message, severity=severity, timeout=8)

    def _delete(self, conversation_id: int, row: int) -> None:
        try:
            deleted = self.store.delete_conversation(conversation_id)
        except Exception as exc:
            self.notify(f"cannot delete #{conversation_id}: {exc}", severity="error", timeout=8)
            return
        if deleted:
            self.notify(f"deleted conversation #{conversation_id}", timeout=3)
        self.refresh_rows()
        if self._rows:
            self.query_one(DataTable).move_cursor(row=min(row, len(self._rows) - 1), scroll=False)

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
