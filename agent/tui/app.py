"""The Textual front end for `agent.chat`.

The LLM turn runs on a worker thread and reports through `ChatObserver`; each call is
handed to the UI thread with `call_from_thread`, so all widget work happens there.
The one blocking call is `request_approval`, which holds the worker until the
operator answers the approval dialog — that is the whole point of the gate.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from textual import on
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Vertical
from textual.content import Content
from textual.screen import Screen
from textual.widgets import Static

from agent.chat import ChatSession
from agent.config import ChatConfig, LLMConfig, LookupConfig, SaltConfig
from agent.history import KIND_CHAT, KIND_SCAN, Conversation, HistoryStore
from agent.tui.input import ChatInput
from agent.tui.screens import (
    APPROVAL_GRACE_SECONDS,
    ApprovalScreen,
    HistoryScreen,
    NewConversationScreen,
    NewTarget,
    ViewerScreen,
)
from agent.tui.text import format_duration
from agent.tui.widgets import (
    ApprovalRecord,
    AssistantMessage,
    Notice,
    ToolCall,
    Transcript,
    UserMessage,
    prompt_text,
    widgets_from_events,
)

COMMANDS = ["/help", "/history", "/new", "/scan", "/verbose", "/reset", "/context", "/quit"]

HELP_TEXT = """\
Commands
  /help      show this help
  /history   search past chats and scans (by minion and time); in the list,
             ctrl+n / ctrl+s start a chat / scan, ctrl+r resumes a stuck scan
             and ctrl+d deletes a conversation
  /new       start a chat with another minion (this chat is closed)
  /scan      queue a scan of a minion, or of all of them
  /verbose   expand or collapse every tool output (also ctrl+o)
  /reset     start a new conversation with the same minion
  /context   show how much of the context budget is in use
  /quit      leave the chat (also ctrl+q)

Editing
  enter              send
  ctrl+j, alt+enter  new line (shift+enter too, where the terminal reports it)
  up / down          move between lines; on the first / last line: recall input history
  ctrl+w, ctrl+u     delete word / delete to line start      ctrl+z, ctrl+y  undo / redo
  ctrl+g             edit the message in $EDITOR             tab  complete a /command
  pgup / pgdn        scroll the transcript (mouse wheel works too)
  ctrl+c             cancel the running turn, clear the input, or quit when it is empty

Approval
  every tool call that reads file content opens a dialog showing the exact file;
  y approves, anything else denies. One approval covers one file."""

SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"


@dataclass
class _Approval:
    name: str
    shown: dict[str, Any]
    event: threading.Event = field(default_factory=threading.Event)
    approved: bool = False

    def resolve(self, approved: bool) -> None:
        self.approved = approved
        self.event.set()


class _Observer:
    """`ChatObserver` for one chat screen. Called on the session's worker thread."""

    def __init__(self, screen: "ChatScreen") -> None:
        self.screen = screen

    def _post(self, fn: Callable, *args: Any) -> None:
        try:
            self.screen.app.call_from_thread(fn, *args)
        except Exception:
            # The app is shutting down; nothing left to draw on.
            pass

    def on_assistant_text(self, chunk: str) -> None:
        self._post(self.screen.add_text, chunk)

    def on_assistant_end(self) -> None:
        self._post(self.screen.turn_ended)

    def on_tool_start(self, name: str, arguments: dict[str, Any]) -> None:
        self._post(self.screen.tool_started, name, arguments)

    def on_tool_end(self, name: str, result: str, *, failed: bool = False) -> None:
        self._post(self.screen.tool_ended, name, result, failed)

    def on_notice(self, text: str) -> None:
        self._post(self.screen.add_notice, text)

    def request_approval(self, name: str, shown: dict[str, Any]) -> bool:
        approval = _Approval(name=name, shown=shown)
        self.screen.pending_approval = approval
        self._post(self.screen.ask_approval, approval)
        approval.event.wait()
        self.screen.pending_approval = None
        return approval.approved


class ChatScreen(Screen[None]):
    DEFAULT_CSS = """
    ChatScreen { layout: vertical; }
    ChatScreen #topbar { background: $primary; color: $text; padding: 0 1; text-style: bold; }
    ChatScreen #input-box { height: auto; border-top: solid $primary; padding: 0 1; }
    ChatScreen ChatInput { height: auto; min-height: 1; max-height: 10; background: transparent; }
    ChatScreen #statusbar { background: $panel; color: $text-muted; padding: 0 1; }
    """

    BINDINGS = [
        Binding("ctrl+o", "toggle_folds", "tool output", show=False),
    ]

    approval_grace = APPROVAL_GRACE_SECONDS

    def __init__(self, session: ChatSession, store: HistoryStore | None) -> None:
        super().__init__()
        self.session = session
        self.store = store
        self.observer = _Observer(self)
        self.busy = False
        self.pending_approval: _Approval | None = None
        self._worker: threading.Thread | None = None
        self._assistant: AssistantMessage | None = None
        self._turn_started = 0.0
        self._spin = 0
        self._phase = "ready"

    # -- layout ----------------------------------------------------------------

    def compose(self) -> ComposeResult:
        yield Static(id="topbar")
        yield Transcript()
        with Vertical(id="input-box"):
            yield ChatInput(COMMANDS)
        yield Static(id="statusbar")

    async def on_mount(self) -> None:
        transcript = self.query_one(Transcript)
        conversation_id = self.session.conversation_id
        if conversation_id is not None and self.store is not None:
            widgets = widgets_from_events(
                self.store.events(conversation_id), include_system=False, link_subagents=False
            )
            await transcript.mount_all(widgets)
            await transcript.mount(Notice(f"! resumed conversation #{conversation_id}"))
        else:
            await transcript.mount(
                Notice(
                    f"! Investigating {self.session.minion}. Inspection tools run on their own; "
                    "file reads and greps ask you first. /help for commands and keys."
                )
            )
            if self.store is None:
                await transcript.mount(
                    Notice("! conversation history is off: this chat is not being recorded")
                )
        self.set_interval(0.1, self._tick)
        self._refresh_bars()
        self.query_one(ChatInput).focus()

    def _refresh_bars(self) -> None:
        conversation = self.session.conversation_id
        top = f"minion: {self.session.minion}   model: {self.session.llm_cfg.model}"
        top += f"   conversation #{conversation}" if conversation is not None else "   (new conversation)"
        self.query_one("#topbar", Static).update(Content(top))

        budget = self.session.llm_cfg.context_char_budget
        used = self.session.context_chars
        percent = used * 100 // max(budget, 1)
        if self.busy:
            spinner = SPINNER[self._spin % len(SPINNER)]
            elapsed = format_duration(time.monotonic() - self._turn_started)
            left = f"{spinner} {self._phase} · {elapsed} · ctrl+c cancels"
        else:
            left = "ready · enter send · ctrl+j newline · /help"
        self.query_one("#statusbar", Static).update(Content(f"{left}   context {percent}%"))

    def _tick(self) -> None:
        if self.busy:
            self._spin += 1
            self._refresh_bars()

    # -- observer callbacks (UI thread) ----------------------------------------

    async def add_text(self, chunk: str) -> None:
        self._phase = "responding"
        if self._assistant is None:
            self._assistant = AssistantMessage(chunk)
            await self.query_one(Transcript).mount(self._assistant)
        else:
            await self._assistant.append_text(chunk)

    def turn_ended(self) -> None:
        self._assistant = None
        self.busy = False
        self._phase = "ready"
        self._refresh_bars()

    async def tool_started(self, name: str, arguments: dict[str, Any]) -> None:
        self._assistant = None
        self._phase = f"running {name}"
        await self.query_one(Transcript).mount(ToolCall(name, arguments))
        self._refresh_bars()

    def tool_ended(self, name: str, result: str, failed: bool) -> None:
        self._phase = "thinking"
        for widget in reversed(self.query_one(Transcript).query(ToolCall)):
            if not widget.has_result and widget.tool_name == name:
                widget.set_result(result, failed=failed)
                break
        self._refresh_bars()

    async def add_notice(self, text: str) -> None:
        self._assistant = None
        await self.query_one(Transcript).mount(Notice(f"! {text}", error=text.startswith("Error")))

    def ask_approval(self, approval: _Approval) -> None:
        self._phase = "waiting for your approval"

        async def answered(approved: bool | None) -> None:
            approved = bool(approved)
            await self.query_one(Transcript).mount(
                ApprovalRecord(approval.name, approval.shown, approved)
            )
            self._phase = "thinking"
            approval.resolve(approved)

        self.app.push_screen(
            ApprovalScreen(approval.name, approval.shown, grace=self.approval_grace), answered
        )

    # -- input -----------------------------------------------------------------

    @on(ChatInput.ScrollTranscript)
    def _scroll(self, event: ChatInput.ScrollTranscript) -> None:
        transcript = self.query_one(Transcript)
        if event.direction < 0:
            transcript.scroll_page_up(animate=False)
        else:
            transcript.scroll_page_down(animate=False)

    @on(ChatInput.Submitted)
    async def _submitted(self, event: ChatInput.Submitted) -> None:
        chat_input = self.query_one(ChatInput)
        text = event.text.strip()
        if not text:
            return
        if text.startswith("/") and "\n" not in text:
            chat_input.remember(text)
            chat_input.load_text("")
            await self._command(text)
            return
        if self.busy:
            self.notify("still working on the last message — ctrl+c cancels it", timeout=3)
            return
        chat_input.remember(text)
        chat_input.load_text("")
        transcript = self.query_one(Transcript)
        await transcript.mount(UserMessage(prompt_text(text)))
        transcript.anchor()
        self.busy = True
        self._phase = "thinking"
        self._turn_started = time.monotonic()
        self._assistant = None
        self._worker = threading.Thread(
            target=self._run_turn, args=(text,), daemon=True, name="chat-turn"
        )
        self._worker.start()
        self._refresh_bars()

    def _run_turn(self, text: str) -> None:
        self.session.send(text, self.observer)
        try:
            self.app.call_from_thread(self._refresh_bars)
        except Exception:
            pass

    async def _command(self, text: str) -> None:
        command = text.split()[0].lower()
        transcript = self.query_one(Transcript)
        if command in ("/quit", "/exit", "/q"):
            self.app.exit()
        elif command == "/help":
            await transcript.mount(Notice(HELP_TEXT))
        elif command == "/verbose":
            expanded = transcript.toggle_all()
            await transcript.mount(
                Notice(f"! tool output {'expanded' if expanded else 'collapsed'} (ctrl+o toggles)")
            )
        elif command == "/reset":
            if self.busy:
                self.notify("wait for the current turn to finish (or ctrl+c it)", severity="warning")
                return
            self.session.reset()
            await transcript.remove_children()
            await transcript.mount(Notice("! conversation cleared; the next message starts a new one"))
            self._refresh_bars()
        elif command == "/context":
            budget = self.session.llm_cfg.context_char_budget
            used = self.session.context_chars
            await transcript.mount(
                Notice(f"! context: {used} / {budget} chars ({used * 100 // max(budget, 1)}%)")
            )
        elif command == "/history":
            self.app.open_history()  # type: ignore[attr-defined]
        elif command == "/new":
            self.app.new_conversation(KIND_CHAT)  # type: ignore[attr-defined]
        elif command == "/scan":
            self.app.new_conversation(KIND_SCAN)  # type: ignore[attr-defined]
        else:
            await transcript.mount(Notice(f"! unknown command: {command} (try /help)"))
        transcript.anchor()

    def action_toggle_folds(self) -> None:
        self.query_one(Transcript).toggle_all()

    # -- cancellation and shutdown ---------------------------------------------

    def interrupt(self) -> None:
        chat_input = self.query_one(ChatInput)
        if self.busy:
            self.session.cancel()
            self._phase = "cancelling"
            self._refresh_bars()
        elif chat_input.selected_text:
            self.app.copy_to_clipboard(chat_input.selected_text)
        elif chat_input.text:
            chat_input.load_text("")
        else:
            self.app.exit()

    def shutdown(self) -> None:
        """Stop the turn, deny any open approval, and close the session."""
        self.session.cancel()
        pending = self.pending_approval
        if pending is not None:
            pending.resolve(False)
        if self._worker is not None:
            self._worker.join(timeout=2)
        self.session.close()


class ChatApp(App[None]):
    TITLE = "salt-security-agent"

    BINDINGS = [
        Binding("ctrl+c", "interrupt", "cancel / quit", priority=True, show=False),
    ]

    def __init__(
        self,
        store: HistoryStore | None,
        llm_cfg: LLMConfig,
        salt_cfg: SaltConfig,
        *,
        lookup_cfg: LookupConfig | None = None,
        chat_cfg: ChatConfig | None = None,
        session: ChatSession | None = None,
        history_query: str = "",
        verify_minion: Callable[[str], None] | None = None,
        resume_scan: Callable[[Conversation], str] | None = None,
        list_minions: Callable[[], list[str]] | None = None,
        start_scan: Callable[[str | None], str] | None = None,
    ) -> None:
        super().__init__()
        self.store = store
        self.llm_cfg = llm_cfg
        self.salt_cfg = salt_cfg
        self.lookup_cfg = lookup_cfg
        self.chat_cfg = chat_cfg
        self.initial_session = session
        self.history_query = history_query
        self.verify_minion = verify_minion
        self.resume_scan = resume_scan
        # Accepted minions for the new-chat/scan picker; None: type the ID by hand.
        self.list_minions = list_minions
        # Queues a scan of one minion (None: all accepted); returns a status line or raises. Blocks.
        self.start_scan = start_scan
        self.chat_screen: ChatScreen | None = None

    def on_mount(self) -> None:
        if self.initial_session is not None:
            self._show_chat(self.initial_session)
        else:
            self.push_screen(
                self._history_screen(self.history_query, standalone=True),
                self._picked_standalone,
            )

    # -- navigation ------------------------------------------------------------

    def _history_screen(self, query: str = "", **kwargs: Any) -> HistoryScreen:
        assert self.store is not None
        return HistoryScreen(self.store, query, resume_scan=self.resume_scan, **kwargs)

    def _show_chat(self, session: ChatSession) -> None:
        if self.chat_screen is not None:
            self.chat_screen.shutdown()
        self.chat_screen = ChatScreen(session, self.store)
        while len(self.screen_stack) > 1:
            self.pop_screen()
        self.push_screen(self.chat_screen)

    def open_history(self) -> None:
        if self.store is None:
            self.notify("conversation history is disabled or unavailable", severity="error")
            return
        if self.chat_screen is not None and self.chat_screen.busy:
            self.notify("wait for the current turn to finish (or ctrl+c it)", severity="warning")
            return
        current_id = self.chat_screen.session.conversation_id if self.chat_screen is not None else None
        self.push_screen(self._history_screen(current_id=current_id), self._picked_from_chat)

    def new_conversation(self, kind: str, query: str = "") -> None:
        """Ask for a minion, then start a chat with it or queue a scan of it."""
        if kind == KIND_CHAT and self.chat_screen is not None and self.chat_screen.busy:
            self.notify("wait for the current turn to finish (or ctrl+c it)", severity="warning")
            return
        if kind == KIND_SCAN and self.start_scan is None:
            self.notify("starting scans is not available here", severity="error")
            return
        self.push_screen(
            NewConversationScreen(kind, self.list_minions, query),
            lambda target: self._start_new(kind, target),
        )

    def _start_new(self, kind: str, target: NewTarget | None) -> None:
        if target is None:
            return
        if kind == KIND_SCAN:
            self.notify(f"queuing a scan of {target.minion or 'all accepted minions'}…", timeout=3)
            self.run_worker(lambda: self._queue_scan(target.minion), thread=True)
            return
        assert target.minion is not None
        if self.chat_screen is not None and self.chat_screen.busy:
            self.notify("wait for the current turn to finish (or ctrl+c it)", severity="warning")
            return
        try:
            if self.verify_minion is not None:
                self.verify_minion(target.minion)
            session = ChatSession(
                minion=target.minion,
                llm_cfg=self.llm_cfg,
                salt_cfg=self.salt_cfg,
                store=self.store,
                lookup_cfg=self.lookup_cfg,
                chat_cfg=self.chat_cfg,
            )
        except Exception as exc:
            self.notify(f"cannot start a chat with {target.minion}: {exc}", severity="error", timeout=8)
            return
        self._show_chat(session)

    def _queue_scan(self, minion: str | None) -> None:
        assert self.start_scan is not None
        try:
            if minion is not None and self.verify_minion is not None:
                self.verify_minion(minion)
            message, severity = self.start_scan(minion), "information"
        except Exception as exc:
            message, severity = f"scan not queued: {exc}", "error"
        self.call_from_thread(self.notify, message, severity=severity, timeout=8)

    def _picked_standalone(self, conversation_id: int | None) -> None:
        if conversation_id is None:
            self.exit()
            return
        if not self._open(conversation_id):
            self.push_screen(
                self._history_screen(self.history_query, standalone=True),
                self._picked_standalone,
            )

    def _picked_from_chat(self, conversation_id: int | None) -> None:
        if conversation_id is not None:
            self._open(conversation_id)

    def _open(self, conversation_id: int) -> bool:
        """Open a conversation. Returns False if nothing was opened."""
        assert self.store is not None
        conversation = self.store.get_conversation(conversation_id)
        if conversation is None:
            self.notify(f"conversation #{conversation_id} no longer exists", severity="error")
            return False
        if conversation.kind != KIND_CHAT:
            standalone = self.chat_screen is None
            self.push_screen(
                ViewerScreen(self.store, conversation),
                (lambda _: self._picked_standalone_reopen()) if standalone else None,
            )
            return True
        if self.chat_screen is not None and self.chat_screen.session.conversation_id == conversation_id:
            return True
        try:
            if self.verify_minion is not None:
                self.verify_minion(conversation.minion)
            session = ChatSession.resume(
                self.store,
                conversation_id,
                self.llm_cfg,
                self.salt_cfg,
                self.lookup_cfg,
                self.chat_cfg,
            )
        except Exception as exc:
            self.notify(f"cannot resume #{conversation_id}: {exc}", severity="error", timeout=8)
            return False
        self._show_chat(session)
        return True

    def _picked_standalone_reopen(self) -> None:
        self.push_screen(
            self._history_screen(self.history_query, standalone=True),
            self._picked_standalone,
        )

    # -- keys ------------------------------------------------------------------

    def action_interrupt(self) -> None:
        screen = self.screen
        if isinstance(screen, ApprovalScreen):
            screen.deny()
        elif hasattr(screen, "interrupt"):
            screen.interrupt()
        else:
            self.exit()

    def on_unmount(self) -> None:
        self.shutdown()

    def shutdown(self) -> None:
        if self.chat_screen is not None:
            self.chat_screen.shutdown()
            self.chat_screen = None


def run_app(app: ChatApp) -> None:
    try:
        app.run()
    finally:
        app.shutdown()
