"""The multi-line message editor at the bottom of the chat."""

from __future__ import annotations

import os
import shlex
import subprocess
import tempfile

from textual import events
from textual.message import Message
from textual.widgets import TextArea

MAX_INPUT_HISTORY = 200

# Keys that insert a line break instead of sending. Terminals report shift+enter
# only with the kitty keyboard protocol, so the others are the dependable ones.
NEWLINE_KEYS = {"ctrl+j", "alt+enter", "shift+enter", "ctrl+enter"}


class ChatInput(TextArea):
    """Enter sends; ctrl+j / alt+enter insert a newline; up/down at the edges recall history."""

    class Submitted(Message):
        def __init__(self, text: str) -> None:
            super().__init__()
            self.text = text

    class ScrollTranscript(Message):
        def __init__(self, direction: int) -> None:
            super().__init__()
            self.direction = direction

    def __init__(self, commands: list[str], **kwargs) -> None:
        super().__init__(
            soft_wrap=True,
            show_line_numbers=False,
            tab_behavior="focus",
            compact=True,
            highlight_cursor_line=False,
            placeholder="Ask about this minion…  (enter send · ctrl+j newline · /help)",
            **kwargs,
        )
        self.commands = commands
        self.sent_history: list[str] = []
        self._history_index: int | None = None
        self._draft = ""

    # -- keys ------------------------------------------------------------------

    async def _on_key(self, event: events.Key) -> None:
        key = event.key
        handled = True
        if key == "enter":
            self.post_message(self.Submitted(self.text))
        elif key in NEWLINE_KEYS:
            self.insert("\n")
        elif key == "up" and self._on_first_line():
            self._recall(-1)
        elif key == "down" and self._on_last_line():
            self._recall(1)
        elif key == "tab":
            self._complete()
        elif key == "pageup":
            self.post_message(self.ScrollTranscript(-1))
        elif key == "pagedown":
            self.post_message(self.ScrollTranscript(1))
        elif key == "ctrl+g":
            self.edit_externally()
        else:
            handled = False
        if handled:
            event.stop()
            event.prevent_default()

    def _on_first_line(self) -> bool:
        start, end = self.selection
        return start == end and self.cursor_location[0] == 0

    def _on_last_line(self) -> bool:
        start, end = self.selection
        return start == end and self.cursor_location[0] == self.document.line_count - 1

    # -- history ---------------------------------------------------------------

    def remember(self, text: str) -> None:
        if text and (not self.sent_history or self.sent_history[-1] != text):
            self.sent_history.append(text)
            del self.sent_history[:-MAX_INPUT_HISTORY]
        self._history_index = None

    def _recall(self, direction: int) -> None:
        if not self.sent_history:
            return
        if self._history_index is None:
            if direction > 0:
                return
            self._draft = self.text
            index = len(self.sent_history) - 1
        else:
            index = self._history_index + direction
        if index < 0:
            return
        if index >= len(self.sent_history):
            self._history_index = None
            self.load_text(self._draft)
        else:
            self._history_index = index
            self.load_text(self.sent_history[index])
        self.move_cursor(self.document.end)

    # -- completion ------------------------------------------------------------

    def _complete(self) -> None:
        text = self.text
        if not text.startswith("/") or "\n" in text or " " in text:
            return
        matches = [command for command in self.commands if command.startswith(text)]
        if not matches:
            return
        if len(matches) == 1:
            completed = matches[0] + " "
        else:
            completed = os.path.commonprefix(matches)
            if completed == text:
                self.app.notify("  ".join(matches), timeout=3)
                return
        self.load_text(completed)
        self.move_cursor(self.document.end)

    # -- external editor ---------------------------------------------------------

    def edit_externally(self) -> None:
        editor = os.environ.get("VISUAL") or os.environ.get("EDITOR") or "vi"
        # NamedTemporaryFile creates the file owner-only.
        with tempfile.NamedTemporaryFile("w+", suffix=".md", prefix="ssa-chat-", delete=False) as handle:
            handle.write(self.text)
            path = handle.name
        try:
            with self.app.suspend():
                subprocess.run([*shlex.split(editor), path], check=False)
            with open(path, encoding="utf-8") as handle:
                text = handle.read()
        except Exception as exc:
            self.app.notify(f"editor failed: {exc}", severity="error")
            return
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass
        self.load_text(text.rstrip("\n"))
        self.move_cursor(self.document.end)
