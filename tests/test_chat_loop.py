from __future__ import annotations

import json
from typing import Any

import agent.chat as chat_module
import agent.llm_agent as llm_agent
from agent.chat import CONTINUE_NUDGE, TRUNCATED_NUDGE, ChatSession, _SentinelFilter
from agent.config import ChatConfig


def tool_call(call_id: str, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": call_id,
        "type": "function",
        "function": {"name": name, "arguments": json.dumps(arguments)},
    }


def text(content: str, finish_reason: str = "stop") -> tuple[dict[str, Any], str]:
    return {"role": "assistant", "content": content}, finish_reason


def calls(*tool_calls: dict[str, Any], finish_reason: str = "tool_calls") -> tuple[dict[str, Any], str]:
    return {"role": "assistant", "content": "", "tool_calls": list(tool_calls)}, finish_reason


class Observer:
    def __init__(self) -> None:
        self.text: list[str] = []
        self.notices: list[str] = []
        self.tools: list[str] = []

    def on_assistant_text(self, chunk: str) -> None:
        self.text.append(chunk)

    def on_assistant_end(self) -> None:
        pass

    def on_tool_start(self, name, arguments) -> None:
        self.tools.append(name)

    def on_tool_end(self, name, result, *, failed=False) -> None:
        pass

    def on_notice(self, text: str) -> None:
        self.notices.append(text)

    def request_approval(self, name, shown) -> bool:
        return True


class Script:
    """Scripted streaming endpoint; streams each reply in two chunks."""

    def __init__(self, *replies: tuple[dict[str, Any], str]) -> None:
        self.replies = list(replies)
        self.requests: list[list[dict[str, Any]]] = []

    def __call__(self, client, url, headers, payload, label, on_text):
        self.requests.append([dict(m) for m in payload["messages"]])
        message, finish_reason = self.replies.pop(0)
        content = message.get("content") or ""
        half = len(content) // 2
        for chunk in (content[:half], content[half:]):
            if chunk:
                on_text(chunk)
        return message, finish_reason


def run(monkeypatch, store, llm_cfg, salt_cfg, script: Script, chat_cfg: ChatConfig | None = None):
    monkeypatch.setattr(chat_module, "stream_chat_completion", script)
    monkeypatch.setattr(chat_module, "approval_required", lambda name, cfg: False)
    monkeypatch.setattr(chat_module, "call_chat_tool", lambda name, *a, **k: f"output of {name}")
    session = ChatSession("web-01", llm_cfg, salt_cfg, store, chat_cfg=chat_cfg)
    observer = Observer()
    session.send("anything odd running?", observer)
    return session, observer


def test_announced_step_is_carried_out(monkeypatch, store, llm_cfg, salt_cfg) -> None:
    script = Script(
        text("I'll look at the process list next."),
        calls(tool_call("t1", "get_processes", {})),
        text("Nothing unusual is running."),
        text("DONE"),
    )
    session, observer = run(monkeypatch, store, llm_cfg, salt_cfg, script)

    assert script.replies == []
    assert observer.tools == ["get_processes"]
    assert observer.notices == ["Auto-continuing (1/3)."]
    assert "DONE" not in "".join(observer.text)
    # The final check-in was sent but, answered with DONE, left no trace behind.
    assert script.requests[-1][-1]["content"] == CONTINUE_NUDGE
    roles = [m["role"] for m in session.messages[1:]]
    assert roles == ["user", "assistant", "user", "assistant", "tool", "assistant"]
    assert session.messages[3]["content"] == CONTINUE_NUDGE
    assert session.messages[-1]["content"] == "Nothing unusual is running."

    stored = store.load_context(session.conversation_id)
    assert stored == session.messages
    nudge = next(
        e
        for e in store.events(session.conversation_id)
        if e.type == "message" and e.data["message"]["content"] == CONTINUE_NUDGE
    )
    assert nudge.data["meta"] == {"auto": True}
    session.close()


def test_tool_calls_run_whatever_the_finish_reason(monkeypatch, store, llm_cfg, salt_cfg) -> None:
    script = Script(
        calls(tool_call("t1", "get_processes", {}), finish_reason="stop"),
        text("All fine."),
        text("DONE"),
    )
    session, observer = run(monkeypatch, store, llm_cfg, salt_cfg, script)
    assert observer.tools == ["get_processes"]
    assert session.messages[3]["role"] == "tool"
    assert "INTERRUPTED" not in session.messages[3]["content"]
    session.close()


def test_question_to_the_operator_ends_the_turn(monkeypatch, store, llm_cfg, salt_cfg) -> None:
    script = Script(text("Which user do you mean?"))
    session, observer = run(monkeypatch, store, llm_cfg, salt_cfg, script)
    assert len(script.requests) == 1
    assert observer.notices == []
    session.close()


def test_truncated_reply_is_continued(monkeypatch, store, llm_cfg, salt_cfg) -> None:
    script = Script(
        text("The process list shows", finish_reason="length"),
        text(" nothing unusual."),
        text("DONE"),
    )
    session, observer = run(monkeypatch, store, llm_cfg, salt_cfg, script)
    assert script.replies == []
    assert session.messages[3] == {"role": "user", "content": TRUNCATED_NUDGE}
    assert "".join(observer.text) == "The process list shows nothing unusual."
    session.close()


def test_auto_continuations_are_capped(monkeypatch, store, llm_cfg, salt_cfg) -> None:
    script = Script(*[text(f"Thought {i}.") for i in range(10)])
    session, observer = run(
        monkeypatch, store, llm_cfg, salt_cfg, script, ChatConfig(max_auto_continues=2)
    )
    assert len(script.requests) == 3
    assert observer.notices == ["Auto-continuing (1/2).", "Auto-continuing (2/2)."]
    session.close()


def test_auto_continue_can_be_disabled(monkeypatch, store, llm_cfg, salt_cfg) -> None:
    script = Script(text("I'll check the crontab next."))
    session, _ = run(
        monkeypatch, store, llm_cfg, salt_cfg, script, ChatConfig(auto_continue=False)
    )
    assert len(script.requests) == 1
    session.close()


def test_tool_round_limit_asks_for_a_summary(monkeypatch, store, llm_cfg, salt_cfg) -> None:
    script = Script(
        calls(tool_call("t1", "get_processes", {})),
        calls(tool_call("t2", "get_processes", {})),
        text("Summary so far."),
    )
    session, observer = run(
        monkeypatch, store, llm_cfg, salt_cfg, script, ChatConfig(max_tool_rounds=2)
    )
    assert script.replies == []
    assert observer.notices == ["Tool-call limit (2 rounds) reached; asking for a summary."]
    assert session.messages[-1]["content"] == "Summary so far."
    session.close()


def test_sentinel_filter() -> None:
    shown: list[str] = []
    released: list[bool] = []
    done = _SentinelFilter(shown.append, lambda: released.append(True))
    for chunk in (" DO", "NE", "."):
        done(chunk)
    assert shown == [] and released == []

    more = _SentinelFilter(shown.append, lambda: released.append(True))
    for chunk in ("Do", "ne with the", " first part"):
        more(chunk)
    assert shown == ["Done with the", " first part"]
    assert released == [True]


def test_scan_runs_tool_calls_reported_with_stop(monkeypatch, llm_cfg, salt_cfg) -> None:
    class FakeResponse:
        def __init__(self, message: dict[str, Any], finish_reason: str) -> None:
            self._payload = {"choices": [{"message": message, "finish_reason": finish_reason}]}

        def json(self) -> dict[str, Any]:
            return self._payload

    queue = [
        FakeResponse(*calls(tool_call("c1", "ls_minion", {"path": "/etc"}), finish_reason="stop")),
        FakeResponse(
            *calls(
                tool_call("c2", "create_report", {"summary": "fine", "overall_risk": "low", "findings": []}),
                finish_reason="stop",
            )
        ),
    ]
    monkeypatch.setattr(llm_agent, "post_with_retry", lambda *a, **k: queue.pop(0))
    called: list[str] = []
    monkeypatch.setattr(
        llm_agent, "call_investigation_tool", lambda name, *a, **k: called.append(name) or "passwd"
    )
    llm_agent.run_agent("web-01", "PID 1 init", llm_cfg, salt_cfg)
    assert called == ["ls_minion", "create_report"]


def test_scan_forces_report_after_truncated_tool_call(monkeypatch, llm_cfg, salt_cfg) -> None:
    class FakeResponse:
        def __init__(self, message: dict[str, Any], finish_reason: str) -> None:
            self._payload = {"choices": [{"message": message, "finish_reason": finish_reason}]}

        def json(self) -> dict[str, Any]:
            return self._payload

    truncated = {
        "id": "c1",
        "type": "function",
        "function": {"name": "create_report", "arguments": '{"summary": "fi'},
    }
    forced = tool_call("c2", "create_report", {"summary": "fine", "overall_risk": "low", "findings": []})
    queue = [
        FakeResponse(*calls(truncated, finish_reason="length")),
        FakeResponse(*calls(forced)),
    ]
    monkeypatch.setattr(llm_agent, "post_with_retry", lambda *a, **k: queue.pop(0))
    called: list[str] = []
    monkeypatch.setattr(
        llm_agent, "call_investigation_tool", lambda name, *a, **k: called.append(name) or ""
    )
    report = llm_agent.run_agent("web-01", "PID 1 init", llm_cfg, salt_cfg)
    assert queue == []
    assert called == []
    assert "fine" in report


def test_scan_caps_the_initial_process_list(monkeypatch, llm_cfg, salt_cfg) -> None:
    from agent.tools.minion_tools import MAX_PROCESS_LIST_CHARS

    sent: list[dict[str, Any]] = []

    class Stop(Exception):
        pass

    def fake_post(client, url, headers, payload, label):
        sent.append(json.loads(json.dumps(payload)))
        raise Stop

    monkeypatch.setattr(llm_agent, "post_with_retry", fake_post)
    try:
        llm_agent.run_agent("web-01", "p" * (MAX_PROCESS_LIST_CHARS * 3), llm_cfg, salt_cfg)
    except Stop:
        pass
    user_message = sent[0]["messages"][1]["content"]
    assert len(user_message) < MAX_PROCESS_LIST_CHARS + 2_000
    assert "process list truncated" in user_message
