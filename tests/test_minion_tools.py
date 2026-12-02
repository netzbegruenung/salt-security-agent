from __future__ import annotations

import shutil
import subprocess

import pytest

from agent.tools import minion_tools
from agent.tools.minion_tools import (
    get_network_connections,
    get_process_details,
    stat_file_minion,
    validate_pid,
    verify_packages,
)


@pytest.fixture
def commands(monkeypatch) -> list[str]:
    sent: list[str] = []

    def fake_salt_run(minion: str, command: str, **_) -> str:
        sent.append(command)
        return "ok"

    monkeypatch.setattr(minion_tools, "salt_run", fake_salt_run)
    return sent


def _assert_valid_sh(script: str) -> None:
    sh = shutil.which("sh")
    if sh is None:
        pytest.skip("no sh available")
    result = subprocess.run([sh, "-n", "-c", script], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_scripts_are_valid_shell(commands) -> None:
    get_network_connections("web-01")
    get_process_details("web-01", 1234)
    verify_packages("web-01")
    verify_packages("web-01", "/usr/bin/sudo")
    stat_file_minion("web-01", "/etc/ssh/sshd_config")
    assert len(commands) == 5
    for script in commands:
        _assert_valid_sh(script)


def test_network_connections_lists_established_only(commands) -> None:
    get_network_connections("web-01")
    assert "ss -tunpe state established" in commands[0]
    assert "SCOPE" in commands[0]


def test_process_details_never_reads_the_environment(commands) -> None:
    get_process_details("web-01", "4711")
    script = commands[0]
    assert "d=/proc/4711;" in script
    assert "environ" not in script
    assert "(deleted)" not in script  # the marker comes from readlink, not from us


@pytest.mark.parametrize("pid", [0, -1, "1; id", "abc", None, True, 1.5, 10**9])
def test_validate_pid_rejects(pid) -> None:
    with pytest.raises(ValueError):
        validate_pid(pid)


def test_validate_pid_accepts() -> None:
    assert validate_pid(1) == 1
    assert validate_pid("42") == 42


def test_path_arguments_are_validated_and_quoted(commands) -> None:
    with pytest.raises(ValueError):
        verify_packages("web-01", "relative/path")
    with pytest.raises(ValueError):
        stat_file_minion("web-01", "/etc/../shadow")
    verify_packages("web-01", "/opt/odd name$(id)")
    assert "p='/opt/odd name$(id)';" in commands[0]
