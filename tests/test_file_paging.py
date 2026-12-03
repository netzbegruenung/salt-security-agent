from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from agent.tools import minion_tools
from agent.tools.minion_tools import (
    DEFAULT_READ_LINES,
    MAX_READ_LINE_CHARS,
    READ_PAGE_CHARS,
    clip_page,
    read_file_minion,
)
from agent.tools.repo_tools import read_repo_file


@pytest.fixture
def local_salt(monkeypatch) -> None:
    """Run the minion scripts with the local shell instead of through salt."""
    sh = shutil.which("sh")
    if sh is None or shutil.which("awk") is None or shutil.which("realpath") is None:
        pytest.skip("needs sh, awk and realpath")

    def fake_salt_run(minion: str, command: str, **_) -> str:
        result = subprocess.run([sh, "-c", command], capture_output=True, text=True)
        return result.stdout.strip()

    monkeypatch.setattr(minion_tools, "salt_run", fake_salt_run)


def test_clip_page_keeps_short_pages() -> None:
    assert clip_page("--- f ---\n     1| a", budget=100) == "--- f ---\n     1| a"


def test_clip_page_cuts_at_a_line_and_names_the_next_offset() -> None:
    page = "--- f ---\n" + "\n".join(f"{n:6d}| {'x' * 50}" for n in range(1, 101))
    clipped = clip_page(page, budget=500)
    body, note = clipped.rsplit("\n", 1)
    assert len(body) <= 500
    last = body.rsplit("\n", 1)[1]
    assert last.endswith("x" * 50)
    number = int(last.split("|")[0])
    assert f"after line {number}" in note
    assert f"continue with offset={number + 1}" in note


def test_clip_page_understands_salt_prefix() -> None:
    page = "web-01: --- f ---\n" + "\n".join(f"web-01: {n:6d}| {'y' * 40}" for n in range(1, 50))
    assert "continue with offset=" in clip_page(page, budget=300)


def test_repo_file_defaults_to_one_page(tmp_path: Path) -> None:
    (tmp_path / "big.sls").write_text("".join(f"line {n}\n" for n in range(1, 1001)))
    output = read_repo_file(tmp_path, "big.sls")
    lines = output.splitlines()
    assert lines[0] == f"--- big.sls (lines 1-{DEFAULT_READ_LINES} of 1000) ---"
    assert len(lines) == DEFAULT_READ_LINES + 1
    assert lines[-1] == f"{DEFAULT_READ_LINES:6d}| line {DEFAULT_READ_LINES}"


def test_repo_file_offset_and_limit(tmp_path: Path) -> None:
    (tmp_path / "f.sls").write_text("".join(f"line {n}\n" for n in range(1, 11)))
    output = read_repo_file(tmp_path, "f.sls", offset=8, limit=50)
    assert output.splitlines() == [
        "--- f.sls (lines 8-10 of 10) ---",
        "     8| line 8",
        "     9| line 9",
        "    10| line 10",
    ]
    assert "past the end" in read_repo_file(tmp_path, "f.sls", offset=11)


def test_repo_file_long_lines_are_clipped(tmp_path: Path) -> None:
    (tmp_path / "min.js").write_text(("z" * 5000 + "\n") * 100)
    output = read_repo_file(tmp_path, "min.js")
    assert len(output) < READ_PAGE_CHARS + 200
    assert "z" * (MAX_READ_LINE_CHARS + 1) not in output
    assert "continue with offset=" in output


def test_minion_read_is_capped(local_salt, tmp_path: Path) -> None:
    target = tmp_path / "huge.log"
    target.write_text(("w" * 3000 + "\n") * 500)
    output = read_file_minion("web-01", str(target.resolve()))
    assert output.startswith(f"--- {target.resolve()} (lines 1-{DEFAULT_READ_LINES} of 500) ---")
    assert len(output) < READ_PAGE_CHARS + 200
    assert "w" * (MAX_READ_LINE_CHARS + 1) not in output
    assert "continue with offset=" in output
