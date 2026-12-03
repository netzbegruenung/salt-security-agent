from __future__ import annotations

import json
from typing import Any

import httpx

import agent.chat as chat_module
import agent.llm_agent as llm_agent
import agent.llm_client as llm_client
import agent.subagent as subagent_module
from agent.chat import ChatSession
from agent.config import ChatConfig
from agent.llm_client import ELIDED_TOOL_RESULT, clip_tool_result, fit_messages, request_chars
from agent.tools.registry import CHAT_TOOLS

HUGE = 200_000


def tool_call(call_id: str, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": call_id,
        "type": "function",
        "function": {"name": name, "arguments": json.dumps(arguments)},
    }


def round_of(prefix: str, count: int) -> dict[str, Any]:
    return {
        "role": "assistant",
        "content": "",
        "tool_calls": [tool_call(f"{prefix}{i}", "ls_minion", {"path": "/"}) for i in range(count)],
    }


class FakeResponse:
    def __init__(self, message: dict[str, Any]) -> None:
        self._payload = {"choices": [{"message": message, "finish_reason": "stop"}]}

    def json(self) -> dict[str, Any]:
        return self._payload


class Endpoint:
    """Records the size of every request; compaction requests (no tools) get a summary."""

    def __init__(self, *replies: dict[str, Any]) -> None:
        self.replies = list(replies)
        self.sizes: list[int] = []

    def __call__(self, client, url, headers, payload, label):
        self.sizes.append(request_chars(payload["messages"], payload.get("tools")))
        if "tools" not in payload:
            return FakeResponse({"role": "assistant", "content": "summary"})
        return FakeResponse(self.replies.pop(0))


def test_clip_keeps_start_and_end() -> None:
    text = "a" * 1000 + "b" * 1000
    clipped = clip_tool_result(text, 400)
    assert clipped.startswith("a" * 300)
    assert clipped.endswith("b" * 100)
    assert "1600 characters omitted" in clipped
    assert clip_tool_result("short", 400) == "short"


def test_fit_elides_oldest_tool_results_first() -> None:
    messages = [
        {"role": "system", "content": "s"},
        {"role": "user", "content": "u"},
        {"role": "assistant", "content": "", "tool_calls": [tool_call("a", "x", {}), tool_call("b", "x", {})]},
        {"role": "tool", "tool_call_id": "a", "content": "1" * 5000},
        {"role": "tool", "tool_call_id": "b", "content": "2" * 5000},
    ]
    fitted = fit_messages(messages, 7000)
    assert request_chars(fitted) <= 7000
    assert fitted[3] == {"role": "tool", "tool_call_id": "a", "content": ELIDED_TOOL_RESULT}
    assert fitted[4] is messages[4]
    assert messages[3]["content"] == "1" * 5000
    assert fit_messages(messages, 10**6) is messages


def test_scan_requests_stay_within_budget(monkeypatch, llm_cfg, salt_cfg) -> None:
    report = tool_call("r", "create_report", {"summary": "fine", "overall_risk": "low", "findings": []})
    endpoint = Endpoint(
        round_of("a", 10),
        round_of("b", 10),
        {"role": "assistant", "content": "", "tool_calls": [report]},
    )
    monkeypatch.setattr(llm_agent, "post_with_retry", endpoint)
    monkeypatch.setattr(llm_client, "post_with_retry", endpoint)
    monkeypatch.setattr(
        llm_agent,
        "call_investigation_tool",
        lambda name, *a, **k: "x" * HUGE if name == "ls_minion" else None,
    )

    result = llm_agent.run_agent("web-01", "PID 1 init", llm_cfg, salt_cfg)

    assert "fine" in result
    assert endpoint.replies == []
    assert max(endpoint.sizes) <= llm_cfg.context_char_budget


def test_subagent_requests_stay_within_budget(monkeypatch, llm_cfg, salt_cfg, subagent_cfg) -> None:
    submit = tool_call("s", "submit_findings", {"findings": "nothing"})
    endpoint = Endpoint(
        round_of("a", 10),
        {"role": "assistant", "content": "", "tool_calls": [submit]},
    )
    monkeypatch.setattr(subagent_module, "post_with_retry", endpoint)
    monkeypatch.setattr(subagent_module, "call_investigation_tool", lambda name, *a, **k: "x" * HUGE)

    with httpx.Client() as client:
        findings = subagent_module.run_subagent(
            client=client,
            headers={},
            task="check",
            context="",
            minion="web-01",
            threat_model="bad things",
            llm_cfg=llm_cfg,
            salt_cfg=salt_cfg,
            subagent_cfg=subagent_cfg,
            index=1,
        )

    assert "nothing" in findings
    assert max(endpoint.sizes) <= llm_cfg.context_char_budget


def test_chat_requests_stay_within_budget(monkeypatch, store, llm_cfg, salt_cfg) -> None:
    replies = [round_of("a", 10), round_of("b", 10), {"role": "assistant", "content": "done"}]
    sizes: list[int] = []

    def stream(client, url, headers, payload, label, on_text):
        sizes.append(request_chars(payload["messages"], payload.get("tools")))
        return replies.pop(0), "stop"

    endpoint = Endpoint()
    monkeypatch.setattr(chat_module, "stream_chat_completion", stream)
    monkeypatch.setattr(llm_client, "post_with_retry", endpoint)
    monkeypatch.setattr(chat_module, "approval_required", lambda name, cfg: False)
    monkeypatch.setattr(chat_module, "call_chat_tool", lambda name, *a, **k: "x" * HUGE)

    session = ChatSession("web-01", llm_cfg, salt_cfg, store, chat_cfg=ChatConfig(auto_continue=False))

    class Observer:
        def __getattr__(self, name):
            return lambda *a, **k: True

    session.send("look around", Observer())

    assert replies == []
    assert max(sizes + endpoint.sizes) <= llm_cfg.context_char_budget
    for message in session.messages:
        if message.get("role") == "tool":
            assert len(message["content"]) < llm_cfg.max_tool_result_chars + 500
    assert request_chars(session.messages, CHAT_TOOLS) == session.context_chars
