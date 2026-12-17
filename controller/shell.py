"""The controller operator shell — a prompt_toolkit prompt on a worker thread.

Storm-themed prompt, dynamic completions (client ids, node ids, attack
methods, campaign names, attack ids, file paths), persisted history at
``controller/data/.history``. Runs on a thread so it coexists with uvicorn; falls
back to plain :func:`input` when prompt_toolkit is missing.
"""
from __future__ import annotations

import os
import pathlib
import threading

from core import get_logger

from .commands import ATTACK_METHODS, COMMAND_WORDS, CommandProcessor

COMPONENT_DIR = pathlib.Path(__file__).resolve().parent
DATA_DIR = COMPONENT_DIR / "data"
HISTORY_PATH = DATA_DIR / ".history"

def _storm_prompt(role: str):
    from prompt_toolkit.formatted_text import FormattedText
    return FormattedText([
        ("class:storm-prompt", "⛈ "),
        ("class:controller-label", "controller"),
        ("class:controller-role", f"[{role}]"),
        ("class:controller-arrow", " ❯ "),
    ])


class _StormCompleter:
    """Context-aware completion: commands first, then the right noun pool."""

    def __init__(self, processor: CommandProcessor):
        self.processor = processor

    # -- pools --------------------------------------------------------------- #
    def _clients(self) -> list[str]:
        return [c["client_id"] for c in self.processor.controller.clients()]

    def _nodes(self) -> list[str]:
        ids = [m["node_id"] for m in self.processor.controller.nodes()]
        from .controller import node_hosts
        return ids + node_hosts(self.processor.config)

    def _campaigns(self) -> list[str]:
        try:
            return [c["name"] for c in self.processor.campaigns.list()]
        except Exception:
            return []

    def _attacks(self) -> list[str]:
        return [a["attack_id"] for a in self.processor.controller.attacks()]

    def _paths(self) -> list[str]:
        try:
            return os.listdir(DATA_DIR) + [str(DATA_DIR)]
        except OSError:
            return []

    def _pool(self, cmd: str, tokens: list[str],
               arg_index: int) -> list[str]:
        """Which completion pool fits (cmd, tokens-so-far, index of the word
        being completed within *tokens*). The caller passes ``arg_index - 1``
        for it, so the first word after *cmd* arrives as index 0 — the
        ``attack``/``campaign`` sub-branches see index 1 because *cmd*'s
        sub-command occupies index 0 of *tokens*."""
        if cmd == "connect":
            return self._nodes()
        if cmd == "attack" and arg_index >= 1:
            sub = tokens[0].lower() if tokens else ""
            if sub == "start":
                if arg_index == 1:
                    return ["all"] + self._clients()
                if arg_index == 2:
                    return ATTACK_METHODS
                return []
            if sub == "stop":
                return self._attacks()
            return []
        if cmd == "campaign":
            sub = tokens[0].lower() if tokens else ""
            if sub in ("run", "stop", "delete", "enable", "disable") \
                    and arg_index == 1:
                return self._campaigns()
            return []
        if cmd == "nodes" and arg_index == 0:
            return ["mesh"]
        if cmd == "bench" and arg_index == 0:
            return self._paths()
        return []

    # -- prompt_toolkit Completer --------------------------------------------- #
    def get_completions(self, document, complete_event):
        from prompt_toolkit.completion import Completion
        text = document.text_before_cursor
        ends_space = text == "" or text[-1].isspace()
        tokens = text.split()
        if not tokens:
            words = list(COMMAND_WORDS)
            prefix = ""
            for w in words:
                if w.startswith(prefix):
                    yield Completion(w, start_position=0)
            return
        cmd = tokens[0].lower()
        if not ends_space and len(tokens) == 1:
            # completing the command word itself
            for w in COMMAND_WORDS:
                if w.startswith(tokens[0].lower()) and w != tokens[0].lower():
                    yield Completion(w, start_position=-len(tokens[0]))
            return
        # subcommand word (e.g. attack start|stop|list)
        arg_index = len(tokens) - (0 if ends_space else 1)
        if cmd in ("attack", "campaign") and arg_index == 1:
            subs = (["start", "stop", "list", "clear"] if cmd == "attack"
                    else ["create", "run", "list", "stop", "delete",
                          "enable", "disable", "clear"])
            cur = "" if ends_space else tokens[-1]
            for s in subs:
                if s.startswith(cur.lower()) and s != cur.lower():
                    yield Completion(s, start_position=-len(cur))
            return
        if arg_index < 1:
            return
        cur = "" if ends_space else tokens[-1]
        start = -len(cur) if cur else 0
        for cand in self._pool(cmd, tokens[1:], arg_index - 1):
            if cand.lower().startswith(cur.lower()) and cand != cur:
                yield Completion(cand, start_position=start)

    async def get_completions_async(self, document, complete_event):
        # prompt_toolkit drives completion through this async form
        # (Buffer.async_completer); the Completer base class wraps the sync
        # generator for subclasses, but _StormCompleter is duck-typed on
        # purpose — shell.py imports prompt_toolkit lazily so the module
        # (and controller/main.py) work without it installed. Without this
        # wrapper TAB completion crashes with AttributeError on pt 3.0.5x.
        for completion in self.get_completions(document, complete_event):
            yield completion


class Shell:
    """The operator shell. :meth:`run` blocks — put it on a thread."""

    def __init__(self, processor: CommandProcessor, logger=None):
        self.processor = processor
        self.log = logger or get_logger("controller.shell")
        self._stop = threading.Event()
        self._session = None

    def stop(self) -> None:
        self._stop.set()
        session = self._session
        if session is not None:
            try:
                session.app_exit()
            except Exception:
                pass

    def run(self) -> None:
        try:
            from prompt_toolkit import PromptSession
            from prompt_toolkit.history import FileHistory
            from prompt_toolkit.styles import Style
            from prompt_toolkit.key_binding import KeyBindings
        except ImportError:
            self.log.info("prompt_toolkit missing — falling back to input()")
            self._run_input()
            return

        kb = KeyBindings()

        @kb.add("c-d")
        def _eof(event):  # Ctrl-D quits like a POSIX shell
            event.app.exit(result=None)

        @kb.add("c-l")
        def _clear(event):  # Ctrl-L clears the screen
            event.app.renderer.clear()

        DATA_DIR.mkdir(parents=True, exist_ok=True)
        self._session = PromptSession(
            completer=_StormCompleter(self.processor),
            history=FileHistory(str(HISTORY_PATH)),
            style=Style.from_dict({
                "storm-prompt": "bold #7dd3fc",
                "controller-label": "bold #e2e8f0",
                "controller-role": "#94a3b8",
                "controller-arrow": "#38bdf8",
            }),
            key_bindings=kb,
            complete_while_typing=False,
            mouse_support=False,
        )
        self._loop_prompt(session_prompt=True)

    # -- loops --------------------------------------------------------------- #
    def _loop_prompt(self, session_prompt: bool) -> None:
        from prompt_toolkit import PromptSession  # noqa: F401 (only if avail)
        session = self._session
        while not self._stop.is_set() and not self.processor.quit_requested:
            try:
                line = session.prompt(_storm_prompt(self.processor.role))
            except KeyboardInterrupt:
                continue
            except EOFError:
                break
            if line is None:
                break
            line = line.strip()
            if not line:
                continue
            out = self.processor.execute(line)
            if out:
                print(out)
        print("⛈ controller out.")

    def _run_input(self) -> None:
        while not self._stop.is_set() and not self.processor.quit_requested:
            try:
                line = input(f"⛈ controller[{self.processor.role}] ❯ ")
            except (KeyboardInterrupt, EOFError):
                print()
                break
            line = line.strip()
            if not line:
                continue
            out = self.processor.execute(line)
            if out:
                print(out)
        print("⛈ controller out.")
