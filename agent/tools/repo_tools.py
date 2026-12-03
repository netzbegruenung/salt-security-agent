from __future__ import annotations

import os
import subprocess
from pathlib import Path

from agent.tools.minion_tools import MAX_READ_LINE_CHARS, clip_page, read_page_range


def _safe_resolve(repo_path: Path, rel_path: str) -> Path:
    """Resolve rel_path under repo_path and raise if it escapes the root.

    Git metadata is off limits as well: `.git` holds the full history, including
    anything (secrets, old pillar data) that was once committed and later removed.
    """
    root = repo_path.resolve()
    resolved = (repo_path / rel_path).resolve()
    if not resolved.is_relative_to(root):
        raise ValueError(f"Path traversal attempt: {rel_path!r}")
    if ".git" in resolved.relative_to(root).parts:
        raise ValueError(f"Git metadata is not readable: {rel_path!r}")
    return resolved


def list_repo_files(repo_path: Path, rel_path: str = "") -> str:
    """List files and directories at rel_path inside the Salt repo via `ls -l`."""
    target = _safe_resolve(repo_path, rel_path) if rel_path else repo_path.resolve()
    if not target.is_dir():
        raise ValueError(f"{rel_path!r} is not a directory in the Salt repo")
    result = subprocess.run(
        ["ls", "-l", "--", str(target)],
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout


def read_repo_file(
    repo_path: Path,
    rel_path: str,
    offset: int = 1,
    limit: int | None = None,
) -> str:
    """Read a page of a file from the Salt repo, prefixed with absolute line numbers.

    Paged like `read_file_minion`: at most MAX_READ_LINES lines and READ_PAGE_CHARS
    characters per call, starting at `offset` (1-based).
    """
    target = _safe_resolve(repo_path, rel_path)
    if not target.is_file():
        raise ValueError(f"{rel_path!r} is not a file in the Salt repo")
    start, end = read_page_range(offset, limit)
    lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    header = f"--- {rel_path} (lines {start}-{min(end, len(lines))} of {len(lines)}) ---"
    if start > len(lines):
        return f"{header}\n(offset {start} is past the end of the file)"
    body = [
        f"{number:6d}| {line[:MAX_READ_LINE_CHARS]}"
        for number, line in enumerate(lines[start - 1:end], start=start)
    ]
    return clip_page("\n".join([header, *body]))


def grep_repo(
    repo_path: Path,
    pattern: str,
    rel_path: str = "",
    max_results: int = 50,
) -> str:
    """Recursively grep for pattern in the Salt repo.
    
    Args:
        repo_path: Root of the Salt repository
        pattern: Text pattern to search for (case-insensitive)
        rel_path: Optional subdirectory to search within
        max_results: Maximum number of matches to return
        
    Returns:
        Formatted string with match snippets: file:line:content
    """
    repo_root = repo_path.resolve()
    start_dir = _safe_resolve(repo_root, rel_path) if rel_path else repo_root
    
    if not start_dir.is_dir():
        raise ValueError(f"{rel_path!r} is not a directory in the Salt repo")
    
    # Directories to exclude
    exclude_dirs = {
        ".git", "__pycache__", "node_modules", ".tox", ".eggs",
        "*.egg-info", "build", "dist", ".pytest_cache", ".mypy_cache"
    }
    
    matches = []
    
    for root, dirs, files in os.walk(start_dir):
        # Filter out excluded directories
        dirs[:] = [d for d in dirs if d not in exclude_dirs]
        
        for file in files:
            # Skip binary files and common non-text files
            if file.endswith((".pyc", ".so", ".bin", ".gz", ".zip", ".tar", ".jpg", ".png", ".gif", ".pdf")):
                continue
            
            file_path = Path(root) / file
            # A symlink inside the repo may point anywhere on the master; only
            # read files that really live under the repo root.
            real_path = file_path.resolve()
            if not real_path.is_relative_to(repo_root):
                continue
            # Covers `.git` files (worktrees, submodules) and symlinks into `.git`.
            if ".git" in real_path.relative_to(repo_root).parts:
                continue
            try:
                content = file_path.read_text(encoding="utf-8", errors="ignore")
                lines = content.splitlines()
                
                for line_num, line in enumerate(lines, start=1):
                    if pattern.lower() in line.lower():
                        rel_file = file_path.relative_to(repo_root)
                        matches.append(f"{rel_file}:{line_num}:{line.rstrip()}")
                        
                        if len(matches) >= max_results:
                            break
                if len(matches) >= max_results:
                    break
            except (UnicodeDecodeError, IOError):
                # Skip files that can't be read as text
                continue
        
        if len(matches) >= max_results:
            break
    
    if not matches:
        return f"No matches found for pattern {pattern!r}"
    
    result = [f"Found {len(matches)} match(es) for pattern {pattern!r}:"]
    result.extend(matches)
    if len(matches) >= max_results:
        result.append(f"... and more (limited to {max_results} results)")
    
    return "\n".join(result)
