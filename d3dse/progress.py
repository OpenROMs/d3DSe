"""Progress lines that stay readable in a log and in a plugin runner."""

from __future__ import annotations

import sys
from typing import TextIO


class Progress:
    """Report a byte counter as newline-terminated lines.

    Interactive terminals get a single rewriting line; captured output (the
    OpenROM V3 runner, CI logs) gets one line per 10% so the log stays scannable.
    """

    def __init__(self, stream: TextIO | None = None, *, quiet: bool = False, step: float = 0.1):
        self.stream = stream if stream is not None else sys.stdout
        self.quiet = quiet
        self.step = step
        self._interactive = bool(getattr(self.stream, "isatty", lambda: False)())

    def line(self, message: str) -> None:
        if not self.quiet:
            print(message, file=self.stream, flush=True)

    def result(self, message: str) -> None:
        """The outcome line: printed even with --quiet."""
        print(message, file=self.stream, flush=True)

    def region(self, label: str, total: int):
        """Return a callback that reports ``label`` as bytes are processed."""
        if self.quiet or total <= 0:
            return lambda done: None

        state = {"done": 0, "next": self.step}

        def report(done: int) -> None:
            state["done"] = done
            fraction = min(done / total, 1.0)
            if self._interactive:
                print(
                    f"\r{label}: {fraction * 100:5.1f}%  {_human(done)} / {_human(total)}",
                    end="",
                    file=self.stream,
                    flush=True,
                )
                if fraction >= 1.0:
                    print(file=self.stream, flush=True)
            elif fraction >= state["next"] or fraction >= 1.0:
                state["next"] = min(1.0, fraction + self.step)
                print(
                    f"{label}: {fraction * 100:3.0f}%  {_human(done)} / {_human(total)}",
                    file=self.stream,
                    flush=True,
                )

        return report


def _human(size: int) -> str:
    value = float(size)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024 or unit == "TiB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{size} B"
