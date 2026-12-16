"""Shared logging for all three components (one format, ANSI colors)."""
from __future__ import annotations

import logging
import sys
import os
from datetime import datetime

_COLORS = {
    "DEBUG": "\x1b[90m",
    "INFO": "\x1b[36m",
    "WARNING": "\x1b[33m",
    "ERROR": "\x1b[31m",
    "CRITICAL": "\x1b[1;31m",
}
_RESET = "\x1b[0m"
_DIM = "\x1b[2m"


class SquallFormatter(logging.Formatter):
    """Timestamped, level-coloured log lines.

    Colour is enabled only when the handler's stream is a TTY (or when
    ``force=True``): redirected logs (``> node.log``, the test harnesses)
    stay plain instead of filling up with ANSI escapes. ``NO_COLOR`` in the
    environment disables colour even on a terminal.
    """

    def __init__(self, color: bool = True):
        super().__init__()
        self._color = color

    def format(self, record: logging.LogRecord) -> str:
        ts = datetime.fromtimestamp(record.created).strftime("%H:%M:%S")
        level = record.levelname
        color = _COLORS.get(level, "") if self._color else ""
        reset = _RESET if self._color else ""
        dim = _DIM if self._color else ""
        name = record.name.removeprefix("squall.")
        msg = record.getMessage()
        if record.exc_info:
            msg = msg + "\n" + self.formatException(record.exc_info)
        return (
            f"{dim}{ts}{reset} {color}{level:<5}{reset} "
            f"{dim}|{reset} {name} - {msg}"
        )


def get_logger(name: str, debug: bool = False) -> logging.Logger:
    logger = logging.getLogger(f"squall.{name}")
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        color = (
            handler.stream.isatty()
            and not os.environ.get("NO_COLOR")
        )
        handler.setFormatter(SquallFormatter(color=color))
        logger.addHandler(handler)
    logger.setLevel(logging.DEBUG if debug else logging.INFO)
    logger.propagate = False
    return logger
