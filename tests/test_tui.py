from __future__ import annotations

import json

import pytest
from textual import events
from textual.app import App, ComposeResult

import agent.chat as chat_module
from agent.chat import ChatSession
from agent.history import KIND_CHAT, KIND_SCAN, Recorder
from agent.llm_client import wrap_untrusted
from agent.tui.app import ChatApp, ChatScreen
from agent.tui.input import ChatInput
from agent.tui.screens import (
    ApprovalScreen,
    ConfirmDeleteScreen,
    HistoryScreen,
    NewConversationScreen,
    ViewerScreen,
)
from agent.tui.widgets import ApprovalRecord, SubagentLink, ToolCall, Transcript, UserMessage

GRACE = 0.3


class ApprovalHost(App):
    def __init__(self) -> None:
        super().__init__()
        self.answers: list[bool] = []

    def ask(self) -> None:
        self.push_screen(ApprovalScreen("read_file_minion", {"file": "/etc/shadow"}, grace=GRACE), self.answers.append)


async def _ask(pilot) -> None:
    pilot.app.ask()
    await pilot.pause()


async def test_keys_during_grace_period_are_ignored() -> None:
    app = ApprovalHost()
    async with app.run_test() as pilot:
        await _ask(pilot)
        await pilot.press("y", "y", "enter")
        assert app.answers == []
        assert isinstance(app.screen, ApprovalScreen)
        await pilot.pause(GRACE + 0.1)
        await pilot.press("y")
        await pilot.pause()
        assert app.answers == [True]


@pytest.mark.parametrize("key", ["n", "enter", "tab", "escape", "space", "Y", "up", "ctrl+y"])
async def test_anything_but_y_denies(key: str) -> None:
    app = ApprovalHost()
    async with app.run_test() as pilot:
        await _ask(pilot)
        await pilot.pause(GRACE + 0.1)
        await pilot.press(key)
        await pilot.pause()
        assert app.answers == ([True] if key == "Y" else [False])


async def test_paste_never_answers() -> None:
    app = ApprovalHost()
    async with app.run_test() as pilot:
        await _ask(pilot)
        await pilot.pause(GRACE + 0.1)
        app.post_message(events.Paste("y"))
        await pilot.pause()
        assert app.answers == []
        assert isinstance(app.screen, ApprovalScreen)


class InputHost(App):
    def __init__(self) -> None:
        super().__init__()
        self.sent: list[str] = []

    def compose(self) -> ComposeResult:
        yield ChatInput(["/help", "/history", "/quit"])

    def on_chat_input_submitted(self, event: ChatInput.Submitted) -> None:
        self.sent.append(event.text)
        chat_input = self.query_one(ChatInput)
        chat_input.remember(event.text)
        chat_input.load_text("")


async def test_input_multiline_history_and_completion() -> None:
    app = InputHost()
    async with app.run_test() as pilot:
        chat_input = app.query_one(ChatInput)
        chat_input.focus()
        await pilot.press(*"hello", "ctrl+j", *"world", "enter")
        assert app.sent == ["hello\nworld"]
        assert chat_input.text == ""

        app.post_message(events.Paste("line one\nline two"))  # as the driver delivers it
        await pilot.pause()
        assert chat_input.text == "line one\nline two"
        assert app.sent == ["hello\nworld"]  # a multi-line paste never sends
        chat_input.load_text("")

        await pilot.press("up")
        assert chat_input.text == "hello\nworld"
        await pilot.press("down")  # cursor ends on the last line, so this leaves history
        assert chat_input.text == ""

        await pilot.press(*"/hi", "tab")
        assert chat_input.text == "/history "


def tool_call(call_id: str, name: str, arguments: dict) -> dict:
    return {"id": call_id, "type": "function", "function": {"name": name, "arguments": json.dumps(arguments)}}


async def _wait_for(pilot, condition, timeout: float = 5.0) -> None:
    for _ in range(int(timeout / 0.05)):
        if condition():
            return
        await pilot.pause(0.05)
    raise AssertionError("condition not met in time")


async def test_chat_turn_with_approval(monkeypatch, store, llm_cfg, salt_cfg) -> None:
    monkeypatch.setattr(ChatScreen, "approval_grace", 0.0)
    monkeypatch.setattr(chat_module, "approval_required", lambda name, cfg: name == "read_file_minion")
    monkeypatch.setattr(chat_module, "prepare_approval", lambda n, a, m, *_: (a, {"file": a["path"]}))
    monkeypatch.setattr(chat_module, "call_chat_tool", lambda *a, **k: "PermitRootLogin [bold]no[/bold]")
    replies = [
        (
            {
                "role": "assistant",
                "content": "Checking **sshd**.",
                "tool_calls": [tool_call("t1", "read_file_minion", {"path": "/etc/ssh/sshd_config"})],
            },
            "tool_calls",
        ),
        ({"role": "assistant", "content": "Root login is disabled."}, "stop"),
    ]

    def stream(client, url, headers, payload, label, on_text):
        message, reason = replies.pop(0) if replies else ({"role": "assistant", "content": "DONE"}, "stop")
        on_text(message["content"])
        return message, reason

    monkeypatch.setattr(chat_module, "stream_chat_completion", stream)

    session = ChatSession("web-01", llm_cfg, salt_cfg, store)
    app = ChatApp(store, llm_cfg, salt_cfg, session=session)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        await pilot.press(*"is root login on?", "enter")
        await _wait_for(pilot, lambda: isinstance(app.screen, ApprovalScreen))
        await pilot.press("y")
        screen = app.chat_screen
        await _wait_for(pilot, lambda: not screen.busy)

        transcript = screen.query_one(Transcript)
        (call,) = transcript.query(ToolCall)
        assert call.has_result
        assert "failed" not in call.classes
        # Minion output is shown literally, never as markup.
        call.expanded = True
        await pilot.pause()
        assert "[bold]no[/bold]" in str(call._body_widget.render())
        (record,) = transcript.query(ApprovalRecord)
        assert "approved" in record.classes
        assert len(transcript.query(UserMessage)) == 1

    conversation = store.get_conversation(session.conversation_id)
    assert conversation.status == "closed"
    assert [e.data["approved"] for e in store.events(conversation.id) if e.type == "approval"] == [True]


class InterruptibleApprovalHost(ApprovalHost):
    BINDINGS = ChatApp.BINDINGS
    action_interrupt = ChatApp.action_interrupt


async def test_ctrl_c_denies_a_pending_approval() -> None:
    app = InterruptibleApprovalHost()
    async with app.run_test() as pilot:
        await _ask(pilot)
        await pilot.press("ctrl+c")  # even inside the grace period
        await pilot.pause()
        assert app.answers == [False]


async def test_ctrl_c_quits_on_empty_input(store, llm_cfg, salt_cfg) -> None:
    session = ChatSession("web-01", llm_cfg, salt_cfg, store)
    app = ChatApp(store, llm_cfg, salt_cfg, session=session)
    async with app.run_test() as pilot:
        await pilot.pause()
        await pilot.press("a", "ctrl+c")
        assert app.chat_screen.query_one(ChatInput).text == ""
        assert app.is_running
        await pilot.press("ctrl+c")
        await pilot.pause()
    assert not app.is_running


def _seed(store) -> tuple[int, int, int]:
    scan = Recorder.start(store, KIND_SCAN, "web-01.example.com", title="scan", nonce="ab12")
    scan.message({"role": "system", "content": "system prompt"})
    scan.message({"role": "user", "content": "task"})
    scan.message({"role": "assistant", "content": None, "tool_calls": [tool_call("c1", "ls_minion", {"path": "/"})]})
    scan.message(
        {"role": "tool", "tool_call_id": "c1", "content": wrap_untrusted("bin\netc", "ab12")},
        tool="ls_minion",
        failed=False,
    )
    child = scan.child("subagent", "web-01.example.com", title="#1: crons")
    child.message({"role": "user", "content": "audit crons"})
    child.finish("done", result="crons ok")
    scan.finish("done", result="# Report\n\nall fine", risk="low")

    chat = Recorder.start(store, KIND_CHAT, "db-01", title="hello", nonce="cd34", status="closed")
    chat.message({"role": "system", "content": "sys"})
    chat.message({"role": "user", "content": "hello"})
    chat.message({"role": "assistant", "content": "hi there"})
    return scan.conversation_id, child.conversation_id, chat.conversation_id


async def test_viewer_follows_a_running_scan(store, llm_cfg, salt_cfg) -> None:
    scan = Recorder.start(store, KIND_SCAN, "web-01.example.com", title="scan", nonce="ab12")
    scan.message({"role": "system", "content": "system prompt"})
    app = ChatApp(store, llm_cfg, salt_cfg, history_query="web")
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        await pilot.press("enter")
        await pilot.pause()
        viewer = app.screen
        assert isinstance(viewer, ViewerScreen) and viewer.live
        viewer._poll_timer.stop()
        viewer._poll_timer = viewer.set_interval(0.05, viewer._poll)

        # A worker in another process writes the call, then later its result.
        scan.message({"role": "assistant", "content": None, "tool_calls": [tool_call("c1", "ls_minion", {"path": "/"})]})
        await _wait_for(pilot, lambda: len(viewer.query(ToolCall)) == 1)
        (call,) = viewer.query(ToolCall)
        assert not call.has_result

        scan.message(
            {"role": "tool", "tool_call_id": "c1", "content": wrap_untrusted("bin\netc", "ab12")},
            tool="ls_minion",
        )
        await _wait_for(pilot, lambda: call.has_result)
        assert call._body == "bin\netc"
        assert len(viewer.query(ToolCall)) == 1

        scan.finish("done", result="# Report\n\nall fine", risk="low")
        await _wait_for(pilot, lambda: not viewer.live)
        assert viewer.conversation.risk == "low"
        assert viewer.query(".report-title")
        assert viewer._poll_timer is None


async def test_history_list_picks_up_new_scans_and_status(store, llm_cfg, salt_cfg) -> None:
    first = Recorder.start(store, KIND_SCAN, "web-01", title="scan")
    app = ChatApp(store, llm_cfg, salt_cfg)
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, HistoryScreen)
        second = Recorder.start(store, KIND_SCAN, "web-02", title="scan")
        screen.action_move(1)  # select the first scan; it must stay selected
        first.finish("done", risk="high")
        screen._poll()
        assert [row.id for row in screen._rows] == [second.conversation_id, first.conversation_id]
        assert screen._rows[1].status == "done"
        assert screen.query_one("DataTable").cursor_row == 1


async def test_history_search_and_viewer(store, llm_cfg, salt_cfg) -> None:
    scan_id, child_id, chat_id = _seed(store)
    app = ChatApp(store, llm_cfg, salt_cfg, history_query="web")
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        assert isinstance(app.screen, HistoryScreen)
        assert [row.id for row in app.screen._rows] == [scan_id]

        await pilot.press("enter")
        await pilot.pause()
        viewer = app.screen
        assert isinstance(viewer, ViewerScreen)
        (call,) = viewer.query(ToolCall)
        assert call._body == "bin\netc"  # markers stripped for display
        (link,) = viewer.query(SubagentLink)
        assert link.conversation_id == child_id

        link.focus()
        await pilot.press("enter")
        await pilot.pause()
        assert isinstance(app.screen, ViewerScreen) and app.screen.conversation.id == child_id

        await pilot.press("escape")
        await pilot.press("escape")
        await pilot.pause()
        assert isinstance(app.screen, HistoryScreen)

        # Tab cycles the kind filter; clearing the search shows the chat.
        search = app.screen.query_one("#query")
        search.value = ""
        await pilot.pause()
        assert {row.id for row in app.screen._rows} == {scan_id, chat_id}
        await pilot.press("tab")  # chats only
        await pilot.pause()
        assert [row.id for row in app.screen._rows] == [chat_id]

        await pilot.press("enter")
        await _wait_for(pilot, lambda: isinstance(app.screen, ChatScreen))
        assert app.chat_screen.session.conversation_id == chat_id
        assert app.chat_screen.session.nonce == "cd34"
        assert len(app.chat_screen.query(UserMessage)) == 1
    assert store.get_conversation(chat_id).status == "closed"


async def test_history_delete_asks_first(store, llm_cfg, salt_cfg) -> None:
    scan_id, child_id, chat_id = _seed(store)
    app = ChatApp(store, llm_cfg, salt_cfg)
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        history = app.screen
        assert isinstance(history, HistoryScreen)
        assert [row.id for row in history._rows] == [chat_id, scan_id]
        history.action_move(1)

        # Anything but y keeps it.
        await pilot.press("ctrl+d")
        await pilot.pause()
        dialog = app.screen
        assert isinstance(dialog, ConfirmDeleteScreen) and dialog.conversation.id == scan_id
        await pilot.press("y")  # inside the grace period: ignored
        assert app.screen is dialog
        await pilot.pause(dialog.grace + 0.1)
        await pilot.press("n")
        await pilot.pause()
        assert app.screen is history
        assert store.get_conversation(scan_id) is not None
        assert history.query_one("#query").value == ""

        await pilot.press("ctrl+d")
        await pilot.pause(app.screen.grace + 0.1)
        await pilot.press("y")
        await pilot.pause()
        assert app.screen is history
        assert store.get_conversation(scan_id) is None
        assert store.get_conversation(child_id) is None
        assert [row.id for row in history._rows] == [chat_id]
        assert history.query_one("DataTable").cursor_row == 0


async def test_history_resumes_only_running_scans(store, llm_cfg, salt_cfg) -> None:
    _, _, chat_id = _seed(store)
    stuck = Recorder.start(store, KIND_SCAN, "web-09", title="scan", task_id="t1")
    asked: list[int] = []

    def resume(conversation) -> str:
        asked.append(conversation.id)
        if len(asked) > 1:
            raise RuntimeError("its task is still active on celery@a")
        return "queued"

    app = ChatApp(store, llm_cfg, salt_cfg, resume_scan=resume)
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        history = app.screen
        assert [row.id for row in history._rows][:2] == [stuck.conversation_id, chat_id]

        await pilot.press("ctrl+r")
        await _wait_for(pilot, lambda: not history._resuming)
        assert asked == [stuck.conversation_id]
        assert any(n.message == "queued" for n in app._notifications)

        await pilot.press("ctrl+r")
        await _wait_for(pilot, lambda: not history._resuming)
        assert any("still active" in n.message and n.severity == "error" for n in app._notifications)

        history.action_move(1)  # a chat: refused without asking the workers
        await pilot.press("ctrl+r")
        await pilot.pause()
        assert len(asked) == 2


async def test_history_cannot_delete_the_open_chat(store, llm_cfg, salt_cfg) -> None:
    _, _, chat_id = _seed(store)
    app = ChatApp(store, llm_cfg, salt_cfg, history_query="db")
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        await pilot.press("enter")
        await _wait_for(pilot, lambda: isinstance(app.screen, ChatScreen))
        app.open_history()
        await pilot.pause()
        history = app.screen
        assert isinstance(history, HistoryScreen)
        history.query_one("#query").value = "db"
        await pilot.pause()
        await pilot.press("ctrl+d")
        await pilot.pause()
        assert app.screen is history
        assert store.get_conversation(chat_id) is not None


async def _open_picker(pilot, *keys: str) -> NewConversationScreen:
    await pilot.press(*keys)
    await _wait_for(pilot, lambda: isinstance(pilot.app.screen, NewConversationScreen))
    picker = pilot.app.screen
    if picker.list_minions is not None:
        await _wait_for(pilot, lambda: picker.minions is not None or picker._error is not None)
    return picker


async def test_new_chat_from_the_history_list(store, llm_cfg, salt_cfg) -> None:
    verified: list[str] = []
    app = ChatApp(
        store,
        llm_cfg,
        salt_cfg,
        verify_minion=verified.append,
        list_minions=lambda: ["web-01", "db-01", "db-02"],
    )
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        picker = await _open_picker(pilot, "ctrl+n")
        assert [t.minion for t in picker._shown] == ["db-01", "db-02", "web-01"]
        await pilot.press(*"db", "down", "enter")
        await _wait_for(pilot, lambda: isinstance(app.screen, ChatScreen))
        assert app.chat_screen.session.minion == "db-02"
        assert verified == ["db-02"]

        # /new from inside the chat replaces it.
        first = app.chat_screen
        await _open_picker(pilot, *"/new", "enter")
        await pilot.press(*"web", "enter")
        await _wait_for(pilot, lambda: isinstance(app.screen, ChatScreen) and app.chat_screen is not first)
        assert app.chat_screen.session.minion == "web-01"


async def test_new_chat_prefills_the_minion_search(store, llm_cfg, salt_cfg) -> None:
    app = ChatApp(store, llm_cfg, salt_cfg, history_query="db 7d", list_minions=lambda: ["web-01", "db-01"])
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        picker = await _open_picker(pilot, "ctrl+n")
        assert picker.query_one("#minion").value == "db"
        await pilot.press("escape")
        await pilot.pause()
        assert isinstance(app.screen, HistoryScreen)


async def test_typed_minion_when_listing_fails(store, llm_cfg, salt_cfg) -> None:
    def broken() -> list[str]:
        raise RuntimeError("salt-key not found")

    app = ChatApp(store, llm_cfg, salt_cfg, list_minions=broken)
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        picker = await _open_picker(pilot, "ctrl+n")
        assert "salt-key not found" in str(picker.query_one("#status").render())
        await pilot.press(*"mail-01", "enter")
        await _wait_for(pilot, lambda: isinstance(app.screen, ChatScreen))
        assert app.chat_screen.session.minion == "mail-01"


async def test_new_scan_from_the_history_list(store, llm_cfg, salt_cfg) -> None:
    started: list[str | None] = []

    def start_scan(minion: str | None) -> str:
        started.append(minion)
        if minion == "db-01":
            raise RuntimeError("a scan of db-01 is already queued or running")
        return f"queued {minion or 'all'}"

    app = ChatApp(store, llm_cfg, salt_cfg, list_minions=lambda: ["web-01", "db-01"], start_scan=start_scan)
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        picker = await _open_picker(pilot, "ctrl+s")
        assert [t.minion for t in picker._shown] == ["db-01", "web-01", None]
        await pilot.press(*"web", "enter")
        await _wait_for(pilot, lambda: started == ["web-01"])
        await _wait_for(pilot, lambda: any(n.message == "queued web-01" for n in app._notifications))
        assert isinstance(app.screen, HistoryScreen)

        await _open_picker(pilot, "ctrl+s")
        await pilot.press(*"db-01", "enter")
        await _wait_for(
            pilot, lambda: any("already queued" in n.message and n.severity == "error" for n in app._notifications)
        )

        # "all" is last and needs an explicit selection.
        picker = await _open_picker(pilot, "ctrl+s")
        assert picker.query_one("OptionList").highlighted == 0
        await pilot.press("down", "down", "enter")
        await _wait_for(pilot, lambda: started[-1:] == [None])


async def test_no_new_chat_while_a_turn_runs(store, llm_cfg, salt_cfg) -> None:
    session = ChatSession("web-01", llm_cfg, salt_cfg, store)
    app = ChatApp(store, llm_cfg, salt_cfg, session=session)
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        app.chat_screen.busy = True
        app.new_conversation("chat")
        await pilot.pause()
        assert isinstance(app.screen, ChatScreen)
        app.new_conversation("scan")  # no start_scan given
        await pilot.pause()
        assert isinstance(app.screen, ChatScreen)
        app.chat_screen.busy = False
