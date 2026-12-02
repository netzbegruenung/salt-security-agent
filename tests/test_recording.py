from __future__ import annotations

import json
from typing import Any

import pytest

import agent.chat as chat_module
import agent.llm_agent as llm_agent
import agent.subagent as subagent_module
from agent.chat import ChatSession, ResumeError
from agent.history import KIND_SCAN, Recorder


class FakeResponse:
    def __init__(self, message: dict[str, Any], finish_reason: str) -> None:
        self._payload = {"choices": [{"message": message, "finish_reason": finish_reason}]}

    def json(self) -> dict[str, Any]:
        return self._payload


def tool_call(call_id: str, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": call_id,
        "type": "function",
        "function": {"name": name, "arguments": json.dumps(arguments)},
    }


def replies(*responses: FakeResponse):
    queue = list(responses)

    def post(client, url, headers, payload, label):
        return queue.pop(0)

    return post


def test_scan_records_everything(monkeypatch, store, llm_cfg, salt_cfg, subagent_cfg) -> None:
    monkeypatch.setattr(
        llm_agent,
        "post_with_retry",
        replies(
            FakeResponse(
                {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        tool_call("c1", "ls_minion", {"path": "/etc"}),
                        tool_call("c2", "spawn_subagent", {"task": "audit crons"}),
                    ],
                },
                "tool_calls",
            ),
            FakeResponse(
                {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        tool_call(
                            "c3",
                            "create_report",
                            {"summary": "fine", "overall_risk": "low", "findings": []},
                        )
                    ],
                },
                "tool_calls",
            ),
        ),
    )
    monkeypatch.setattr(
        subagent_module,
        "post_with_retry",
        replies(
            FakeResponse(
                {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        tool_call("s1", "submit_findings", {"findings": "crons ok", "risk_observed": "none"})
                    ],
                },
                "tool_calls",
            )
        ),
    )
    monkeypatch.setattr(llm_agent, "call_investigation_tool", lambda *a, **k: "passwd\nshadow")

    recorder = Recorder.start(store, KIND_SCAN, "web-01")
    report = llm_agent.run_agent(
        "web-01", "PID 1 init", llm_cfg, salt_cfg, subagent_cfg=subagent_cfg, recorder=recorder
    )

    scan = store.get_conversation(recorder.conversation_id)
    assert scan.status == "done"
    assert scan.risk == "low"
    assert scan.result == report
    assert scan.nonce

    events = store.events(scan.id)
    roles = [e.data["message"]["role"] for e in events if e.type == "message"]
    assert roles == ["system", "user", "assistant", "tool", "tool", "assistant", "tool"]
    ls_result = next(
        e for e in events if e.type == "message" and e.data["message"].get("tool_call_id") == "c1"
    )
    assert ls_result.data["meta"] == {"tool": "ls_minion", "failed": False}
    assert f"⟦UNTRUSTED-DATA:{scan.nonce}⟧" in ls_result.data["message"]["content"]

    (child,) = store.children(scan.id)
    assert child.kind == "subagent"
    assert child.status == "done"
    assert "crons ok" in child.result
    assert any(e.type == "subagent" and e.data["conversation_id"] == child.id for e in events)


class Observer:
    def __init__(self, approve: bool = True) -> None:
        self.approve = approve
        self.text: list[str] = []
        self.notices: list[str] = []
        self.approvals: list[tuple[str, dict]] = []

    def on_assistant_text(self, chunk: str) -> None:
        self.text.append(chunk)

    def on_assistant_end(self) -> None:
        pass

    def on_tool_start(self, name, arguments) -> None:
        pass

    def on_tool_end(self, name, result, *, failed=False) -> None:
        pass

    def on_notice(self, text: str) -> None:
        self.notices.append(text)

    def request_approval(self, name, shown) -> bool:
        self.approvals.append((name, shown))
        return self.approve


def fake_stream(*messages: dict[str, Any]):
    """Replies in order, then answers every check-in with DONE."""
    queue = list(messages)

    def stream(client, url, headers, payload, label, on_text):
        message = queue.pop(0) if queue else {"role": "assistant", "content": "DONE"}
        if message.get("content"):
            on_text(message["content"])
        return message, "tool_calls" if message.get("tool_calls") else "stop"

    return stream


@pytest.fixture
def gated_tools(monkeypatch):
    monkeypatch.setattr(chat_module, "approval_required", lambda name, cfg: name == "read_file_minion")
    monkeypatch.setattr(
        chat_module,
        "prepare_approval",
        lambda name, arguments, minion, *_: (arguments, {"file": arguments["path"]}),
    )
    monkeypatch.setattr(chat_module, "call_chat_tool", lambda *a, **k: "PermitRootLogin no")


def test_chat_is_recorded_and_resumes(monkeypatch, store, llm_cfg, salt_cfg, gated_tools) -> None:
    monkeypatch.setattr(
        chat_module,
        "stream_chat_completion",
        fake_stream(
            {
                "role": "assistant",
                "content": "Let me read sshd_config.",
                "tool_calls": [tool_call("t1", "read_file_minion", {"path": "/etc/ssh/sshd_config"})],
            },
            {"role": "assistant", "content": "Root login is disabled."},
        ),
    )
    session = ChatSession("web-01", llm_cfg, salt_cfg, store)
    assert session.conversation_id is None  # nothing recorded before the first message
    session.send("is root login enabled?\nplease check", Observer())
    conversation_id = session.conversation_id
    messages_before = list(session.messages)
    nonce = session.nonce
    session.close()

    conversation = store.get_conversation(conversation_id)
    assert conversation.status == "closed"
    assert conversation.title == "is root login enabled? please check"
    approvals = [e for e in store.events(conversation_id) if e.type == "approval"]
    assert approvals[0].data == {
        "tool": "read_file_minion",
        "shown": {"file": "/etc/ssh/sshd_config"},
        "approved": True,
    }

    resumed = ChatSession.resume(store, conversation_id, llm_cfg, salt_cfg)
    assert resumed.nonce == nonce
    assert resumed.conversation_id == conversation_id
    assert resumed.messages[1:] == messages_before[1:]
    assert store.get_conversation(conversation_id).status == "open"

    monkeypatch.setattr(
        chat_module,
        "stream_chat_completion",
        fake_stream({"role": "assistant", "content": "Still disabled."}),
    )
    resumed.send("and now?", Observer())
    assert store.load_context(conversation_id)[-1]["content"] == "Still disabled."
    resumed.close()


def test_denied_call_is_recorded(monkeypatch, store, llm_cfg, salt_cfg, gated_tools) -> None:
    monkeypatch.setattr(
        chat_module,
        "stream_chat_completion",
        fake_stream(
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [tool_call("t1", "read_file_minion", {"path": "/etc/shadow"})],
            },
            {"role": "assistant", "content": "OK, I won't."},
        ),
    )
    session = ChatSession("web-01", llm_cfg, salt_cfg, store)
    session.send("read shadow", Observer(approve=False))
    events = store.events(session.conversation_id)
    assert [e.data["approved"] for e in events if e.type == "approval"] == [False]
    tool_result = next(e for e in events if e.type == "message" and e.data["message"]["role"] == "tool")
    assert tool_result.data["meta"]["failed"] is True
    assert tool_result.data["message"]["content"].startswith("DENIED")


def test_reset_starts_a_new_conversation(monkeypatch, store, llm_cfg, salt_cfg) -> None:
    monkeypatch.setattr(
        chat_module,
        "stream_chat_completion",
        fake_stream({"role": "assistant", "content": "a"}, {"role": "assistant", "content": "b"}),
    )
    session = ChatSession("web-01", llm_cfg, salt_cfg, store)
    session.send("first", Observer())
    first = session.conversation_id
    session.reset()
    assert store.get_conversation(first).status == "closed"
    session.send("second", Observer())
    assert session.conversation_id not in (None, first)


def test_resume_repairs_dangling_tool_calls(store, llm_cfg, salt_cfg) -> None:
    recorder = Recorder.start(store, "chat", "web-01", nonce="abcd")
    recorder.message({"role": "system", "content": "old"})
    recorder.message({"role": "user", "content": "q"})
    recorder.message(
        {"role": "assistant", "content": "", "tool_calls": [tool_call("t9", "ls_minion", {"path": "/"})]}
    )
    session = ChatSession.resume(store, recorder.conversation_id, llm_cfg, salt_cfg)
    assert session.messages[-1]["role"] == "tool"
    assert session.messages[-1]["tool_call_id"] == "t9"
    assert store.load_context(recorder.conversation_id)[-1]["tool_call_id"] == "t9"


def test_scans_cannot_be_resumed(store, llm_cfg, salt_cfg) -> None:
    scan = Recorder.start(store, KIND_SCAN, "web-01")
    with pytest.raises(ResumeError):
        ChatSession.resume(store, scan.conversation_id, llm_cfg, salt_cfg)
