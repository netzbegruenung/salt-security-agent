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


_PS_HEADER = "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND"


def _ps_line(pid: int, vsz: int, command: str) -> str:
    return f"root {pid:>11}  0.0  0.0 {vsz:>6} {vsz:>5} ?        S    Oct30   0:00 {command}"


def _run_process_awk(monkeypatch, ps_output: str) -> str:
    """Run get_processes' real shell pipeline with `ps aux` replaced by canned output."""
    sh = shutil.which("sh")
    if sh is None or shutil.which("awk") is None:
        pytest.skip("no sh/awk available")

    def fake_salt_run(minion: str, command: str, **_) -> str:
        assert command.startswith("ps aux | ")
        script = command[len("ps aux | "):]
        result = subprocess.run(
            [sh, "-c", script], input=ps_output, capture_output=True, text=True, check=True
        )
        return "\n".join(f"{minion}: {line}" for line in result.stdout.strip().splitlines())

    monkeypatch.setattr(minion_tools, "salt_run", fake_salt_run)
    return minion_tools.get_processes("pve-01")


def test_process_list_omits_kernel_threads_and_salt_prefix(monkeypatch) -> None:
    lines = [_PS_HEADER, _ps_line(1, 26168, "/usr/lib/systemd/systemd --system")]
    lines += [_ps_line(100 + i, 0, f"[kworker/{i}:0H-events_highpri]") for i in range(500)]
    # User space dressed up as a kernel thread must stay visible.
    lines.append(_ps_line(9999, 4242, "[kworker/0:1]"))
    output = _run_process_awk(monkeypatch, "\n".join(lines) + "\n")

    assert "pve-01: " not in output
    assert "events_highpri" not in output
    assert "[kworker/0:1]" in output
    assert "... [500 kernel threads omitted]" in output
    assert output.splitlines()[0] == _PS_HEADER


def test_process_list_cuts_long_command_lines(monkeypatch) -> None:
    kvm = "/usr/bin/kvm -id 101 " + "-device virtio-net-pci,mac=BC:24:11:00:00:01 " * 200
    output = _run_process_awk(monkeypatch, f"{_PS_HEADER}\n{_ps_line(4711, 9999, kvm)}\n")
    line = output.splitlines()[1]
    assert line.endswith(" ... [cut]")
    assert len(line) <= minion_tools.MAX_PROCESS_LINE_CHARS + len(" ... [cut]")


def test_process_list_is_capped(monkeypatch) -> None:
    lines = [_PS_HEADER] + [_ps_line(10 + i, 1000, "/usr/bin/worker " + "x" * 300) for i in range(2000)]
    output = _run_process_awk(monkeypatch, "\n".join(lines) + "\n")
    assert len(output) < minion_tools.MAX_PROCESS_LIST_CHARS + 200
    assert output.endswith(f"[process list truncated at {minion_tools.MAX_PROCESS_LIST_CHARS} characters]")


def _run_ls(monkeypatch, path: str) -> str:
    sh = shutil.which("sh")
    if sh is None:
        pytest.skip("no sh available")

    def fake_salt_run(minion: str, command: str, **_) -> str:
        return subprocess.run([sh, "-c", command], capture_output=True, text=True).stdout.strip()

    monkeypatch.setattr(minion_tools, "salt_run", fake_salt_run)
    return minion_tools.ls_minion("web-01", path)


def test_ls_is_capped(monkeypatch, tmp_path) -> None:
    for i in range(minion_tools.MAX_LS_ENTRIES + 50):
        (tmp_path / f"upload-{i:05d}-{'x' * 600}.jpg"[:250]).touch()
    output = _run_ls(monkeypatch, str(tmp_path))
    lines = output.splitlines()
    # "total", ".", "..", then entries: 353 lines, of which 301 are shown.
    assert len(lines) == minion_tools.MAX_LS_ENTRIES + 2
    assert lines[-1] == f"... [52 more entries not shown; listing stopped at {minion_tools.MAX_LS_ENTRIES}]"
    assert max(len(line) for line in lines) <= minion_tools.MAX_LS_LINE_CHARS


def test_ls_small_directory_and_errors_pass_through(monkeypatch, tmp_path) -> None:
    (tmp_path / "shell.php").touch()
    output = _run_ls(monkeypatch, str(tmp_path))
    assert "shell.php" in output
    assert "not shown" not in output
    assert "No such file" in _run_ls(monkeypatch, str(tmp_path / "missing"))
