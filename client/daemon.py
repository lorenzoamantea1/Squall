"""Client background service — daemonising + autostart (stdlib only).

Two halves of "the client should be hidden, running in the background,
start at startup":

* :func:`spawn_background` — detach from the terminal. POSIX: double fork
  (the child is orphaned to init) + ``os.setsid`` (no controlling
  terminal), stdio redirected to ``data/client.log`` (rotated at ~1 MiB,
  one ``.1`` kept); the child writes ``data/client.pid`` (removed on
  exit) and the parent exits once that file exists. Windows: re-exec self
  via ``subprocess`` with ``CREATE_NO_WINDOW | DETACHED_PROCESS`` and the
  same log/PID handling. The child sees ``SQUALL_DAEMON=1``
  (:func:`is_background_child`) so it never daemonises twice — the banner
  and the methods list land in the log, not the terminal.
* :func:`autostart` — ``install``/``uninstall``/``status`` for
  start-at-login: Windows writes the HKCU ``...\\CurrentVersion\\Run``
  key; Linux writes a **systemd user** unit (when ``/run/systemd/system``
  exists, with a ``loginctl enable-linger`` hint) else an XDG
  ``~/.config/autostart`` desktop entry. Both point at the packaged
  executable when the client is packaged (see :func:`packaged_executable`),
  at ``python client/main.py`` otherwise.

Lives in ``client/`` (layering: the controller never imports it) and
imports nothing but the stdlib. Test seams: ``_IS_WINDOWS``,
``_systemd_available``, ``_run_cmd``.
"""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import time
from typing import Callable, Optional

#: Set in the background child's environment (parent → child) so the child
#: recognises itself and does not daemonise again.
DAEMON_ENV = "SQUALL_DAEMON"

LOG_MAX_BYTES = 1_048_576  # ~1 MiB; rotate keeping exactly one .1
PID_TIMEOUT_S = 10.0       # the parent waits this long for the pid file

UNIT_NAME = "squall-client.service"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_VALUE = "SquallClient"
DESKTOP_NAME = "squall-client.desktop"

_LINGER_HINT = ("hint: 'loginctl enable-linger $USER' keeps the client "
                "running after you log out")

_IS_WINDOWS = os.name == "nt"


def is_background_child() -> bool:
    """True inside the process spawned by :func:`spawn_background`."""
    return os.environ.get(DAEMON_ENV) == "1"


# -- resolved self-location --------------------------------------------------- #

def packaged_executable() -> Optional[str]:
    """This client's own executable for packaged builds (PyInstaller exe,
    Nuitka binary, ``.pyz``); ``None`` when running from a source tree.
    ``destroy`` deletes it; the autostart entries point at it."""
    if getattr(sys, "frozen", False):          # PyInstaller
        return sys.executable
    if "__compiled__" in globals():            # Nuitka onefile/standalone
        return sys.argv[0]
    if any(part.endswith(".pyz")
           for part in pathlib.Path(__file__).resolve().parts):
        return sys.argv[0]                     # zipapp
    return None


def autostart_command() -> str:
    """Quoted command line that runs this client (Run key / ExecStart)."""
    exe = packaged_executable()
    if exe:
        return f'"{exe}"'
    main_py = pathlib.Path(__file__).resolve().parent / "main.py"
    return f'"{sys.executable}" "{main_py}"'


def _self_cmd(extra_args: list[str]) -> list[str]:
    """argv for re-exec'ing this client (the Windows background re-exec)."""
    exe = packaged_executable()
    if exe:
        return [exe, *extra_args]
    return [sys.executable,
            str(pathlib.Path(__file__).resolve().parent / "main.py"),
            *extra_args]


# -- log + pid file ------------------------------------------------------------- #

def rotate_log(log_path: pathlib.Path) -> None:
    """Cap the daemon log: over ~1 MiB → ``<name>.1`` (exactly one kept)."""
    try:
        if log_path.exists() and log_path.stat().st_size > LOG_MAX_BYTES:
            one = log_path.with_name(log_path.name + ".1")
            if one.exists():
                one.unlink()
            log_path.replace(one)
    except OSError:
        pass


def open_log(log_path: pathlib.Path):
    """Open the daemon log for append, creating parents + rotating first."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    rotate_log(log_path)
    return log_path.open("a", encoding="utf-8")


def write_pid(pid_path: pathlib.Path) -> None:
    pid_path.parent.mkdir(parents=True, exist_ok=True)
    pid_path.write_text(f"{os.getpid()}\n", encoding="utf-8")


def remove_pid(pid_path: pathlib.Path) -> None:
    try:
        pid_path.unlink(missing_ok=True)
    except OSError:
        pass


# -- background (daemon) --------------------------------------------------------- #

def spawn_background(data_dir: pathlib.Path, run: Callable[[], None], *,
                     log_name: str = "client.log",
                     pid_name: str = "client.pid",
                     extra_args: Optional[list[str]] = None,
                     timeout: float = PID_TIMEOUT_S) -> None:
    """Run *run()* detached from the terminal; return once it is up.

    POSIX: double fork + ``os.setsid``, stdio redirected to
    ``data_dir/log_name``; the grandchild calls *run()* (which must write
    ``data_dir/pid_name`` — :func:`client.main` does) and exits. Windows:
    re-exec self hidden with ``CREATE_NO_WINDOW | DETACHED_PROCESS``,
    stdio to the same log (the re-exec'd process takes the same *run*
    path through ``main.py``; *run* itself is the POSIX grandchild's
    entry). Either way the parent returns once the pid file exists, and
    raises :exc:`RuntimeError` when the child never comes up.
    """
    data_dir.mkdir(parents=True, exist_ok=True)
    log_path = data_dir / log_name
    pid_path = data_dir / pid_name
    env = dict(os.environ)
    env[DAEMON_ENV] = "1"

    if _IS_WINDOWS:
        flags = 0x08000000 | 0x00000008  # CREATE_NO_WINDOW | DETACHED_PROCESS
        with open_log(log_path) as log:
            subprocess.Popen(_self_cmd(extra_args or []),
                             creationflags=flags,
                             stdin=subprocess.DEVNULL,
                             stdout=log, stderr=log,
                             env=env, close_fds=True)
        _wait_for_child(pid_path, timeout, log_path)
        _announce(pid_path, log_path)
        return

    # POSIX: double fork — the grandchild belongs to init, not this shell.
    if os.fork() > 0:
        _wait_for_child(pid_path, timeout, log_path)
        _announce(pid_path, log_path)
        sys.stdout.flush()
        sys.stderr.flush()
        return  # the caller (client/main.py) exits 0 once the child is up
    os.setsid()
    if os.fork() > 0:
        os._exit(0)
    # Grandchild: stdio → the log (banner + methods land there, not the
    # terminal), then the caller's flow.
    sys.stdout.flush()
    sys.stderr.flush()
    os.environ[DAEMON_ENV] = "1"  # so client.main sees the background child
    # (the pid-file path keys off it)
    log_fd = os.open(str(log_path),
                     os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    os.dup2(log_fd, 0)
    os.dup2(log_fd, 1)
    os.dup2(log_fd, 2)
    if log_fd > 2:
        os.close(log_fd)
    try:
        run()
    finally:
        remove_pid(pid_path)
        sys.stdout.flush()
        sys.stderr.flush()
        os._exit(0)


def _wait_for_child(pid_path: pathlib.Path, timeout: float,
                    log_path: pathlib.Path) -> None:
    """Poll for the child's pid file; raise when it never appears."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if pid_path.exists():
            return
        time.sleep(0.05)
    raise RuntimeError(
        f"background client did not start within {timeout:.0f}s "
        f"(no {pid_path.name}; see {log_path})"
    )


def _announce(pid_path: pathlib.Path, log_path: pathlib.Path) -> None:
    pid = pid_path.read_text().strip() if pid_path.exists() else "?"
    print(f"squall client backgrounded (pid {pid}, log {log_path})",
          flush=True)


# -- autostart -------------------------------------------------------------------- #

def autostart(action: str) -> str:
    """``install``/``uninstall``/``status`` — returns the report text.

    Windows: the HKCU Run key. Linux: a systemd user unit when
    ``/run/systemd/system`` exists, else an XDG autostart desktop entry.
    """
    if _IS_WINDOWS:
        table = {"install": _win_install, "uninstall": _win_uninstall,
                 "status": _win_status}
    elif _systemd_available():
        table = {"install": _systemd_install, "uninstall": _systemd_uninstall,
                 "status": _systemd_status}
    else:
        table = {"install": _desktop_install, "uninstall": _desktop_uninstall,
                 "status": _desktop_status}
    if action not in table:
        raise ValueError(f"unknown autostart action {action!r} — "
                         f"choose from install, uninstall, status")
    return table[action]()


# -- Windows (winreg imported lazily — Windows-only module) ---------------------- #

def _win_install() -> str:
    import winreg
    cmd = autostart_command()
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, RUN_KEY, 0,
                            winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, RUN_VALUE, 0, winreg.REG_SZ, cmd)
    return f"autostart installed: HKCU\\{RUN_KEY} '{RUN_VALUE}' = {cmd}"


def _win_uninstall() -> str:
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0,
                            winreg.KEY_ALL_ACCESS) as key:
            winreg.DeleteValue(key, RUN_VALUE)
    except FileNotFoundError:
        return f"autostart not installed (no '{RUN_VALUE}' in HKCU Run)"
    return f"autostart removed: HKCU\\{RUN_KEY} '{RUN_VALUE}'"


def _win_status() -> str:
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
            value, _ = winreg.QueryValueEx(key, RUN_VALUE)
    except FileNotFoundError:
        return "autostart: not installed (HKCU Run key absent)"
    return f"autostart: installed — HKCU Run '{RUN_VALUE}' = {value}"


# -- Linux: systemd user unit (preferred) ----------------------------------------- #

def _systemd_available() -> bool:
    return pathlib.Path("/run/systemd/system").is_dir()


def _unit_path() -> pathlib.Path:
    return pathlib.Path.home() / ".config" / "systemd" / "user" / UNIT_NAME


def _unit_text() -> str:
    return (
        "[Unit]\n"
        "Description=Squall client (storm-fleet worker)\n"
        "\n"
        "[Service]\n"
        f"ExecStart={autostart_command()}\n"
        "Restart=on-failure\n"
        "RestartSec=5\n"
        "\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )


def _run_cmd(argv: list[str]) -> subprocess.CompletedProcess:
    """systemctl/loginctl helper — a test seam (fake it on a headless box)."""
    return subprocess.run(argv, capture_output=True, text=True)


def _linger_enabled() -> Optional[bool]:
    """loginctl's Linger for this user; ``None`` when loginctl is absent."""
    r = _run_cmd(["loginctl", "show-user", os.environ.get("USER", ""),
                  "-p", "Linger"])
    if r.returncode != 0:
        return None
    return "Linger=yes" in r.stdout


def _systemd_install() -> str:
    unit = _unit_path()
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text(_unit_text(), encoding="utf-8")
    _run_cmd(["systemctl", "--user", "daemon-reload"])
    r = _run_cmd(["systemctl", "--user", "enable", "--now", UNIT_NAME])
    lines = [f"autostart installed: {unit} (systemd --user)"]
    if r.returncode != 0:
        lines.append("note: 'systemctl --user enable --now' failed — the "
                     "unit file is in place; enable it manually (no "
                     "systemd user bus?)")
    if _linger_enabled() is False:
        lines.append(_LINGER_HINT)
    return "\n".join(lines)


def _systemd_uninstall() -> str:
    unit = _unit_path()
    _run_cmd(["systemctl", "--user", "disable", "--now", UNIT_NAME])
    unit.unlink(missing_ok=True)
    _run_cmd(["systemctl", "--user", "daemon-reload"])
    return f"autostart removed: {unit} (systemd --user)"


def _systemd_status() -> str:
    unit = _unit_path()
    r = _run_cmd(["systemctl", "--user", "is-enabled", UNIT_NAME])
    state = r.stdout.strip() or (
        "unknown (systemctl user bus unavailable)" if r.returncode != 0
        else "enabled")
    lines = [f"autostart: systemd --user — unit "
             f"{'present' if unit.exists() else 'absent'}, service {state}"]
    if _linger_enabled() is False:
        lines.append(_LINGER_HINT)
    return "\n".join(lines)


# -- Linux fallback: XDG autostart desktop entry ----------------------------------- #

def _desktop_path() -> pathlib.Path:
    return pathlib.Path.home() / ".config" / "autostart" / DESKTOP_NAME


def _desktop_text() -> str:
    return (
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=Squall Client\n"
        f"Exec={autostart_command()}\n"
        "Terminal=false\n"
        "X-GNOME-Autostart-enabled=true\n"
    )


def _desktop_install() -> str:
    path = _desktop_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_desktop_text(), encoding="utf-8")
    return f"autostart installed: {path} (XDG autostart)"


def _desktop_uninstall() -> str:
    path = _desktop_path()
    if path.exists():
        path.unlink()
        return f"autostart removed: {path} (XDG autostart)"
    return f"autostart not installed (no {path.name})"


def _desktop_status() -> str:
    path = _desktop_path()
    if path.exists():
        return f"autostart: XDG autostart — {path} present"
    return f"autostart: not installed (no {path})"
