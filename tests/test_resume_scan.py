from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

import agent.llm_agent as llm_agent
from agent.history import KIND_SCAN, KIND_SUBAGENT, Recorder
from agent.llm_agent import INTERRUPTED_ALERT_RESULT, INTERRUPTED_RESULT, ScanResumeError, resume_agent

REPO_CONFIG = Path(__file__).resolve().parent.parent / "config.toml"


class FakeResponse:
    def __init__(self, message: dict[str, Any], finish_reason: str) -> None:
        self._payload = {"choices": [{"message": message, "finish_reason": finish_reason}]}

    def json(self) -> dict[str, Any]:
        return self._payload


def tool_call(call_id: str, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    return {"id": call_id, "type": "function", "function": {"name": name, "arguments": json.dumps(arguments)}}


def _stuck_scan(store, nonce: str = "ab12") -> tuple[Recorder, Recorder]:
    """A scan whose worker died while a sub-agent and an alert were in flight."""
    scan = Recorder.start(store, KIND_SCAN, "web-01", task_id="t1", nonce=nonce)
    scan.message({"role": "system", "content": "system prompt"})
    scan.message({"role": "user", "content": "task"})
    scan.message(
        {
            "role": "assistant",
            "content": None,
            "tool_calls": [
                tool_call("c1", "ls_minion", {"path": "/"}),
                tool_call("c2", "spawn_subagent", {"task": "audit crons"}),
                tool_call("c3", "send_alert", {"severity": "high", "title": "x", "details": "y"}),
            ],
        }
    )
    scan.message({"role": "tool", "tool_call_id": "c1", "content": "bin"}, tool="ls_minion", failed=False)
    child = scan.child(KIND_SUBAGENT, "web-01", title="#1: audit crons")
    child.message({"role": "user", "content": "audit crons"})
    return scan, child


def test_resume_continues_the_same_record(monkeypatch, store, llm_cfg, salt_cfg, subagent_cfg) -> None:
    scan, child = _stuck_scan(store)
    sent: list[dict] = []

    def post(client, url, headers, payload, label):
        sent.append({**payload, "messages": list(payload["messages"])})
        return FakeResponse(
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    tool_call("c4", "create_report", {"summary": "ok", "overall_risk": "medium", "findings": []})
                ],
            },
            "tool_calls",
        )

    monkeypatch.setattr(llm_agent, "post_with_retry", post)
    conversation = store.get_conversation(scan.conversation_id)
    report = resume_agent(conversation, store, llm_cfg, salt_cfg, subagent_cfg=subagent_cfg)

    resumed = store.get_conversation(scan.conversation_id)
    assert resumed.status == "done" and resumed.risk == "medium" and resumed.result == report
    assert store.get_conversation(child.conversation_id).status == "failed"

    (payload,) = sent
    messages = payload["messages"]
    assert [m["role"] for m in messages] == ["system", "user", "assistant", "tool", "tool", "tool"]
    answers = {m["tool_call_id"]: m["content"] for m in messages if m["role"] == "tool"}
    assert answers == {"c1": "bin", "c2": INTERRUPTED_RESULT, "c3": INTERRUPTED_ALERT_RESULT}
    # One of two sub-agents is used up; the second is still on offer.
    assert any(tool["function"]["name"] == "spawn_subagent" for tool in payload["tools"])

    types = [event.type for event in store.events(scan.conversation_id)]
    assert "notice" in types
    # Everything after the restart lands in the same log, so the context rebuilds cleanly.
    assert store.load_context(scan.conversation_id)[-1]["tool_call_id"] == "c4"


def test_resume_finishes_a_scan_that_already_reported(monkeypatch, store, llm_cfg, salt_cfg) -> None:
    scan = Recorder.start(store, KIND_SCAN, "web-01", nonce="ab12")
    scan.message({"role": "system", "content": "system prompt"})
    scan.message({"role": "user", "content": "task"})
    scan.message(
        {
            "role": "assistant",
            "content": None,
            "tool_calls": [tool_call("c1", "create_report", {"summary": "s", "overall_risk": "low", "findings": []})],
        }
    )
    monkeypatch.setattr(llm_agent, "post_with_retry", lambda *a: pytest.fail("no LLM call needed"))
    report = resume_agent(store.get_conversation(scan.conversation_id), store, llm_cfg, salt_cfg)
    conversation = store.get_conversation(scan.conversation_id)
    assert conversation.status == "done" and conversation.risk == "low" and conversation.result == report


def test_resume_after_a_final_answer_forces_the_report(monkeypatch, store, llm_cfg, salt_cfg) -> None:
    scan = Recorder.start(store, KIND_SCAN, "web-01", nonce="ab12")
    scan.message({"role": "system", "content": "system prompt"})
    scan.message({"role": "user", "content": "task"})
    scan.message({"role": "assistant", "content": "all looks fine"})
    choices: list = []

    def post(client, url, headers, payload, label):
        choices.append(payload["tool_choice"])
        return FakeResponse(
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [tool_call("c1", "create_report", {"summary": "s", "overall_risk": "none"})],
            },
            "tool_calls",
        )

    monkeypatch.setattr(llm_agent, "post_with_retry", post)
    resume_agent(store.get_conversation(scan.conversation_id), store, llm_cfg, salt_cfg)
    assert choices == [{"type": "function", "function": {"name": "create_report"}}]
    assert store.get_conversation(scan.conversation_id).status == "done"


def test_only_scans_with_context_resume(store, llm_cfg, salt_cfg) -> None:
    chat = Recorder.start(store, "chat", "web-01", nonce="ab12")
    with pytest.raises(ScanResumeError):
        resume_agent(store.get_conversation(chat.conversation_id), store, llm_cfg, salt_cfg)
    empty = Recorder.start(store, KIND_SCAN, "web-01", nonce="ab12")
    with pytest.raises(ScanResumeError):
        resume_agent(store.get_conversation(empty.conversation_id), store, llm_cfg, salt_cfg)


@pytest.fixture
def tasks(monkeypatch):
    monkeypatch.setenv("SALT_SECURITY_AGENT_CONFIG", str(REPO_CONFIG))
    import agent.tasks as tasks

    return tasks


class FakeInspect:
    def __init__(self, replies) -> None:
        self.replies = replies
        self.queried: tuple = ()

    def query_task(self, *ids):
        self.queried = ids
        return self.replies


def _patch_inspect(monkeypatch, tasks, replies) -> FakeInspect:
    inspect = FakeInspect(replies)
    monkeypatch.setattr(tasks.app.control, "inspect", lambda timeout: inspect)
    return inspect


def test_request_resume_refuses_live_or_unverifiable_scans(monkeypatch, store, tasks) -> None:
    scan, _ = _stuck_scan(store)
    conversation = store.get_conversation(scan.conversation_id)
    queued: list = []
    monkeypatch.setattr(tasks.resume_scan, "apply_async", lambda args: queued.append(args))

    _patch_inspect(monkeypatch, tasks, None)
    with pytest.raises(tasks.ResumeRefused, match="no worker answered"):
        tasks.request_resume(conversation)

    inspect = _patch_inspect(monkeypatch, tasks, {"celery@a": {}, "celery@b": {"t1": ["active", {}]}})
    with pytest.raises(tasks.ResumeRefused, match="celery@b"):
        tasks.request_resume(conversation)
    assert inspect.queried == ("t1",)

    scan.finish("done")
    with pytest.raises(tasks.ResumeRefused, match="running"):
        tasks.request_resume(store.get_conversation(scan.conversation_id))
    assert queued == []


def test_request_resume_queues_a_dead_scan(monkeypatch, store, tasks) -> None:
    scan, _ = _stuck_scan(store)
    conversation = store.get_conversation(scan.conversation_id)
    queued: list = []

    class Result:
        id = "t2"

    monkeypatch.setattr(tasks.resume_scan, "apply_async", lambda args: queued.append(args) or Result())
    _patch_inspect(monkeypatch, tasks, {"celery@a": {}})
    assert "t2" in tasks.request_resume(conversation)
    assert queued == [[conversation.id, "t1"]]


def test_resume_task_claims_the_scan_once(monkeypatch, store, tasks) -> None:
    scan, _ = _stuck_scan(store)
    runs: list[int] = []
    delivered: list = []
    monkeypatch.setattr(tasks, "open_store", lambda cfg: store)
    monkeypatch.setattr(tasks, "refresh_in_progress", lambda *a: None)
    monkeypatch.setattr(tasks, "_deliver", lambda minion, report: delivered.append((minion, report)))
    monkeypatch.setattr(tasks, "resume_agent", lambda conversation, *a, **k: runs.append(conversation.id) or "report")

    tasks.resume_scan.apply(args=[scan.conversation_id, "t1"], task_id="t2")
    assert runs == [scan.conversation_id]
    assert delivered == [("web-01", "report")]
    assert store.get_conversation(scan.conversation_id).task_id == "t2"

    # A second request made against the old task ID finds the scan taken.
    tasks.resume_scan.apply(args=[scan.conversation_id, "t1"], task_id="t3")
    assert runs == [scan.conversation_id]
