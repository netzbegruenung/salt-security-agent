from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import httpx
import pytest

import agent.llm_agent as llm_agent
import agent.subagent as subagent_module
import agent.tools.registry as registry
from agent.config import load_config

FILE_TOOLS = ("read_file_minion", "grep_file_minion", "stat_file_minion")

BASE_CONFIG = """
[scanning]
parallel_hosts = 1
scan_period = "daily"
[llm]
url = "http://llm.invalid/v1"
access_token = "x"
model = "m"
threat_model_path = "t"
task_path = "t"
[salt]
repo_path = "/srv/salt"
{extra}
[celery]
broker_url = "redis://"
result_backend = "redis://"
"""


def tool_call(call_id: str, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": call_id,
        "type": "function",
        "function": {"name": name, "arguments": json.dumps(arguments)},
    }


class FakeResponse:
    def __init__(self, *tool_calls: dict[str, Any]) -> None:
        message = {"role": "assistant", "content": "", "tool_calls": list(tool_calls)}
        self._payload = {"choices": [{"message": message, "finish_reason": "tool_calls"}]}

    def json(self) -> dict[str, Any]:
        return self._payload


@pytest.fixture
def reads(monkeypatch) -> list[tuple[str, str]]:
    """Fake the minion: /etc/link resolves to /etc/real, every file tool is recorded."""
    calls: list[tuple[str, str]] = []
    monkeypatch.setattr(
        registry, "resolve_path_minion", lambda minion, path: "/etc/real" if path == "/etc/link" else path
    )
    monkeypatch.setattr(
        registry,
        "read_file_minion",
        lambda minion, path, **k: calls.append(("read_file_minion", path)) or f"content of {path}",
    )
    monkeypatch.setattr(
        registry,
        "grep_file_minion",
        lambda minion, pattern, path, **k: calls.append(("grep_file_minion", path)) or "1:match",
    )
    monkeypatch.setattr(
        registry,
        "stat_file_minion",
        lambda minion, path: calls.append(("stat_file_minion", path)) or "--- stat ---",
    )
    return calls


def test_config_flag(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text(BASE_CONFIG.format(extra=""), encoding="utf-8")
    assert load_config(path).salt.scan_file_reads is False

    path.write_text(BASE_CONFIG.format(extra="scan_file_reads = true"), encoding="utf-8")
    assert load_config(path).salt.scan_file_reads is True

    path.write_text(BASE_CONFIG.format(extra='scan_file_reads = "false"'), encoding="utf-8")
    with pytest.raises(ValueError, match="scan_file_reads"):
        load_config(path)


def test_tools_offered_only_with_flag(salt_cfg) -> None:
    names = {tool["function"]["name"] for tool in registry.investigation_tools(salt_cfg)}
    assert not names & set(FILE_TOOLS)

    enabled = replace(salt_cfg, scan_file_reads=True)
    offered = {
        tool["function"]["name"]: tool["function"]["description"]
        for tool in registry.investigation_tools(enabled)
    }
    for name in FILE_TOOLS:
        assert name in offered
        assert "approval" not in offered[name]
    # Preapproved fixed reads stay a separate setting.
    assert "get_users" not in offered
    assert "get_os_info" not in offered


def test_schemas_match_chat_variant() -> None:
    chat = {tool["function"]["name"]: tool["function"]["parameters"] for tool in registry.CHAT_ONLY_TOOLS}
    scan = {tool["function"]["name"]: tool["function"]["parameters"] for tool in registry.SCAN_FILE_TOOLS}
    assert chat == scan


def test_refused_without_flag(salt_cfg, reads) -> None:
    for name in FILE_TOOLS:
        result = registry.call_scan_file_tool(name, {"path": "/etc/hosts", "pattern": "x"}, "web-01", salt_cfg)
        assert result.startswith("REFUSED")
    assert reads == []
    assert registry.call_scan_file_tool("ls_minion", {"path": "/"}, "web-01", salt_cfg) is None


def test_dispatch_resolves_symlinks(salt_cfg, reads) -> None:
    enabled = replace(salt_cfg, scan_file_reads=True)
    result = registry.call_scan_file_tool("read_file_minion", {"path": "/etc/link"}, "web-01", enabled)
    assert result.startswith("(note: /etc/link resolves to /etc/real)")
    assert "content of /etc/real" in result
    registry.call_scan_file_tool("grep_file_minion", {"path": "/etc/hosts", "pattern": "x"}, "web-01", enabled)
    registry.call_scan_file_tool("stat_file_minion", {"path": "/etc/hosts"}, "web-01", enabled)
    assert reads == [
        ("read_file_minion", "/etc/real"),
        ("grep_file_minion", "/etc/hosts"),
        ("stat_file_minion", "/etc/hosts"),
    ]


@pytest.mark.parametrize("path", ["etc/hosts", "/etc/../shadow", None])
def test_invalid_paths_rejected(salt_cfg, reads, path) -> None:
    enabled = replace(salt_cfg, scan_file_reads=True)
    with pytest.raises(ValueError):
        registry.call_scan_file_tool("read_file_minion", {"path": path}, "web-01", enabled)
    assert reads == []


def test_chat_still_requires_approval(salt_cfg, reads) -> None:
    enabled = replace(salt_cfg, scan_file_reads=True)
    for name in FILE_TOOLS:
        assert registry.approval_required(name, enabled)
        assert registry.call_investigation_tool(name, {"path": "/etc/hosts"}, "web-01", enabled) is None
        result = registry.call_chat_tool(name, {"path": "/etc/hosts", "pattern": "x"}, "web-01", enabled)
        assert result.startswith("REFUSED")
    assert reads == []


def test_scan_reads_file_with_flag(monkeypatch, llm_cfg, salt_cfg, reads) -> None:
    sent: list[dict[str, Any]] = []
    queue = [
        FakeResponse(tool_call("c1", "read_file_minion", {"path": "/etc/hosts"})),
        FakeResponse(tool_call("c2", "create_report", {"summary": "fine", "overall_risk": "low", "findings": []})),
    ]

    def fake_post(client, url, headers, payload, label):
        sent.append(json.loads(json.dumps(payload)))
        return queue.pop(0)

    monkeypatch.setattr(llm_agent, "post_with_retry", fake_post)
    llm_agent.run_agent("web-01", "PID 1 init", llm_cfg, replace(salt_cfg, scan_file_reads=True))
    assert reads == [("read_file_minion", "/etc/hosts")]
    assert "# Reading Files" in sent[0]["messages"][0]["content"]
    tool_result = sent[1]["messages"][-1]
    assert tool_result["role"] == "tool"
    assert "content of /etc/hosts" in tool_result["content"]
    assert "UNTRUSTED-DATA" in tool_result["content"]


def test_scan_without_flag_refuses(monkeypatch, llm_cfg, salt_cfg, reads) -> None:
    sent: list[dict[str, Any]] = []
    queue = [
        FakeResponse(tool_call("c1", "read_file_minion", {"path": "/etc/hosts"})),
        FakeResponse(tool_call("c2", "create_report", {"summary": "fine", "overall_risk": "low", "findings": []})),
    ]

    def fake_post(client, url, headers, payload, label):
        sent.append(json.loads(json.dumps(payload)))
        return queue.pop(0)

    monkeypatch.setattr(llm_agent, "post_with_retry", fake_post)
    llm_agent.run_agent("web-01", "PID 1 init", llm_cfg, salt_cfg)
    assert reads == []
    assert "# Reading Files" not in sent[0]["messages"][0]["content"]
    assert "REFUSED" in sent[1]["messages"][-1]["content"]


def test_subagent_reads_file_with_flag(monkeypatch, llm_cfg, salt_cfg, subagent_cfg, reads) -> None:
    sent: list[dict[str, Any]] = []
    queue = [
        FakeResponse(tool_call("c1", "grep_file_minion", {"path": "/etc/hosts", "pattern": "evil"})),
        FakeResponse(tool_call("c2", "submit_findings", {"findings": "nothing"})),
    ]

    def fake_post(client, url, headers, payload, label):
        sent.append(json.loads(json.dumps(payload)))
        return queue.pop(0)

    monkeypatch.setattr(subagent_module, "post_with_retry", fake_post)
    with httpx.Client() as client:
        findings = subagent_module.run_subagent(
            client=client,
            headers={},
            task="check hosts",
            context="",
            minion="web-01",
            threat_model="bad things",
            llm_cfg=llm_cfg,
            salt_cfg=replace(salt_cfg, scan_file_reads=True),
            subagent_cfg=subagent_cfg,
            index=1,
        )
    assert "nothing" in findings
    assert reads == [("grep_file_minion", "/etc/hosts")]
    offered = {tool["function"]["name"] for tool in sent[0]["tools"]}
    assert set(FILE_TOOLS) <= offered
    assert "# Reading Files" in sent[0]["messages"][0]["content"]
