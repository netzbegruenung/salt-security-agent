from __future__ import annotations

from pathlib import Path

import pytest

from agent.config import HistoryConfig, LLMConfig, SaltConfig, SubagentConfig
from agent.history import HistoryStore


@pytest.fixture
def store(tmp_path: Path) -> HistoryStore:
    store = HistoryStore(tmp_path / "history.db")
    yield store
    store.close()


@pytest.fixture
def history_cfg(tmp_path: Path) -> HistoryConfig:
    return HistoryConfig(database_path=tmp_path / "history.db")


@pytest.fixture
def llm_cfg(tmp_path: Path) -> LLMConfig:
    threat = tmp_path / "threat_models"
    tasks = tmp_path / "tasks"
    threat.mkdir()
    tasks.mkdir()
    (threat / "default.md").write_text("look for bad things", encoding="utf-8")
    (tasks / "default.md").write_text("investigate", encoding="utf-8")
    return LLMConfig(
        url="http://llm.invalid/v1",
        access_token="x",
        model="test-model",
        threat_model_path=threat,
        task_path=tasks,
    )


@pytest.fixture
def salt_cfg(tmp_path: Path) -> SaltConfig:
    return SaltConfig(repo_path=tmp_path)


@pytest.fixture
def subagent_cfg() -> SubagentConfig:
    return SubagentConfig(enabled=True, max_spawns=2, max_iterations=3)
