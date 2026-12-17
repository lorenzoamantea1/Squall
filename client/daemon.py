"""Client background service — daemonising, hidden data dir, autostart.

Three halves of "the client should be hidden, running in the background,
start at startup, leave fewer traces":

* :func:`spawn_background` — detach from the terminal. POSIX: double fork
  (the child is orphaned to init) + ``os.setsid`` (no controlling
  terminal); Windows: re-exec self via ``subprocess`` with
  ``CREATE_NO_WINDOW | DETACHED_PROCESS``. The child's stdio is piped
  into an **encrypted** log writer (:func:`start_log_writer` — per-record
  ChaCha20-Poly1305 lines in ``client.log``, rotated at ~1 MiB keeping
  one ``.1``); the child writes ``client.pid`` (removed on exit) and the
  parent exits once that file exists. The child sees ``SQUALL_DAEMON=1``
  (:func:`is_background_child`) so it never daemonises twice — the banner
  and the methods list land in the log, not the terminal.
* :func:`resolve_data_dir` — where a packaged client keeps its data: the
  user data dir (``$XDG_DATA_HOME/<name>`` / ``~/.local/share/<name>``,
  ``%LOCALAPPDATA%\\<Display>``) when writable, else a hidden dir beside
  the executable (``<exe dir>/.<name>``). Source trees keep the visible
  plaintext ``client/data``.
* :func:`autostart` — ``install``/``uninstall``/``status`` for
  start-at-login, named after the client (``hostworker.service`` /
  ``hostworker.desktop`` / Run ``HostWorker``): Windows writes the HKCU
  ``...\\CurrentVersion\\Run`` key; Linux writes a **systemd user** unit
  (when ``/run/systemd/system`` exists, with a ``loginctl enable-linger``
  hint) else an XDG ``~/.config/autostart`` desktop entry. Both point at
  the packaged executable when the client is packaged (see
  :func:`packaged_executable`), at ``python client/main.py`` otherwise.

Lives in ``client/`` (layering: the controller never imports it); uses
the stdlib + :mod:`client.vault` (cryptography-backed). Test seams:
``_IS_WINDOWS``, ``_systemd_available``, ``_run_cmd``.
"""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import threading
import time
from typing import Callable, Optional

from client.vault import Vault, encrypt_record, load_or_create_key

#: Set in the background child's environment (parent → child) so the child
#: recognises itself and does not daemonise again.
DAEMON_ENV = "SQUALL_DAEMON"

#: Set by the zipapp bootstrap (honoured by :func:`packaged_executable`) so
#: the payload recognises its own artifact.
PACKAGED_ENV = "SQUALL_PACKAGED"

LOG_MAX_BYTES = 1_048_576  # ~1 MiB; rotate keeping exactly one .1
PID_TIMEOUT_S = 10.0       # the parent waits this long for the pid file

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"

_LINGER_HINT = ("hint: 'loginctl enable-linger $USER' keeps the client "
                "running after you log out")

_IS_WINDOWS = os.name == "nt"

#: Display-name overrides (svchost-style camelCase for the default names).
_DISPLAY_OVERRIDES = {"hostworker": "HostWorker",
                      "squall-client": "SquallClient"}


def is_background_child() -> bool:
    """True inside the process spawned by :func:`spawn_background`."""
    return os.environ.get(DAEMON_ENV) == "1"


# -- client name + data-dir resolution ------------------------------------------ #

def client_name() -> str:
    """The client's name for artifact/data/autostart naming: the packaged
    executable's stem when built (``hostworker`` by default), else
    ``squall-client`` (source-tree runs)."""
    exe = packaged_executable()
    if exe:
        return pathlib.Path(exe).stem or "squall-client"
    return "squall-client"


def display_name(name: Optional[str] = None) -> str:
    """Human form used by the Run value, the unit/desktop ``Name`` and the
    Windows data dir (``hostworker`` → ``HostWorker``)."""
    name = name or client_name()
    if name in _DISPLAY_OVERRIDES:
        return _DISPLAY_OVERRIDES[name]
    return name[:1].upper() + name[1:]


def set_hidden(path) -> None:
    """FILE_ATTRIBUTE_HIDDEN on Windows (no-op elsewhere — dot-names hide
    on Unix). Best-effort: never breaks a run."""
    if not _IS_WINDOWS:
        return
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        attrs = k32.GetFileAttributesW(str(path))
        if attrs == 0xFFFFFFFF:      # INVALID_HANDLE_VALUE — gone
            return
        k32.SetFileAttributesW(str(path), attrs | 0x2)
    except Exception:
        pass


def resolve_data_dir(name: Optional[str] = None) -> pathlib.Path:
    """Where this client keeps its data:

    1. **source tree** → ``client/data`` (visible, plaintext — dev mode);
    2. **packaged** → the user data dir (``$XDG_DATA_HOME/<name>`` or
       ``~/.local/share/<name>`` on Linux, ``%LOCALAPPDATA%\\<Display>``
       on Windows) when it can be created and written;
    3. else the **hidden fallback** beside the executable
       (``<exe dir>/.<name>`` — dot-name on Unix, hidden attribute on
       Windows) for read-only or portable installs (Program Files, USB).

    Everything that hangs off the data dir (keys/, trust.json,
    client.toml, client.log, client.pid, vault.key) follows this choice.
    """
    exe = packaged_executable()
    if exe is None:                              # source tree
        return pathlib.Path(__file__).resolve().parent / "data"
    name = name or client_name()
    if _IS_WINDOWS:
        base = os.environ.get("LOCALAPPDATA") or str(
            pathlib.Path.home() / "AppData" / "Local")
        cand = pathlib.Path(base) / display_name(name)
    else:
        base = os.environ.get("XDG_DATA_HOME") or str(
            pathlib.Path.home() / ".local" / "share")
        cand = pathlib.Path(base) / name
    if _writable_dir(cand):
        return cand
    fallback = pathlib.Path(exe).resolve().parent / f".{name}"
    fallback.mkdir(parents=True, exist_ok=True)
    set_hidden(fallback)
    return fallback


def _writable_dir(path: pathlib.Path) -> bool:
    """mkdir + probe: True when *path* is a writable directory."""
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / f".squall-probe-{os.getpid()}"
        probe.write_text("x")
        probe.unlink()
        return True
    except OSError:
        return False


# -- resolved self-location --------------------------------------------------- #

def packaged_executable() -> Optional[str]:
    """This client's own executable for packaged builds (PyInstaller exe,
    Nuitka binary, zipapp container — the bootstrap marks it via
    ``SQUALL_PACKAGED``); ``None`` when running from a source tree.
    ``destroy`` deletes it; the autostart entries point at it."""
    marked = os.environ.get(PACKAGED_ENV)
    if marked:
        return marked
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
    """Unlink *pid_path* only when it names THIS process. A double-spawn
    sibling's exit must not eat the pidfile a newer child has since
    written (the old unconditional unlink deleted the service-managed
    child's file, leaving the guard blind while it lived)."""
    try:
        holder = pid_path.read_text().strip()
    except OSError:
        return                          # missing/unreadable — nothing to do
    if holder == str(os.getpid()):
        try:
            pid_path.unlink()
        except OSError:
            pass


def _pid_alive(pid: int) -> bool:
    """Liveness probe: ``os.kill(pid, 0)`` on POSIX; the process table on
    Windows (``os.kill(pid, 0)`` sends CTRL_C_EVENT there — ask via
    OpenProcess/GetExitCodeProcess, like :func:`set_hidden`)."""
    if pid <= 0 or pid == os.getpid():
        return False
    if _IS_WINDOWS:
        try:
            import ctypes
            k32 = ctypes.windll.kernel32
            h = k32.OpenProcess(0x1000, False, pid)  # QUERY_LIMITED_INFORMATION
            if not h:
                return False
            code = ctypes.c_ulong()
            k32.GetExitCodeProcess(h, ctypes.byref(code))
            k32.CloseHandle(h)
            return code.value == 259    # STILL_ACTIVE
        except Exception:
            return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True        # alive, just not ours to signal
    except OSError:
        return False
    return True


def child_alive(data_dir: pathlib.Path, pid_name: str = "client.pid") -> bool:
    """The single-instance guard: True when a child process is alive.

    Primary: the pidfile — ``pidfile -> pid -> :func:`_pid_alive```; a
    stale pidfile (killed child), this process's own pid or a malformed
    file read no answer *from the file*. Fallback (Linux/systemd): when
    the file carries no answer, ask the user service's MainPID
    (``systemctl --user show -p MainPID -p FragmentPath <unit>`` —
    best-effort through the timeout-protected :func:`_run_cmd`;
    "0"/failure → not alive), so the guard stays correct under pidfile
    loss (a sibling's exit used to eat the holder's file) and under
    service-managed runs. The MainPID is trusted only when the manager's
    fragment IS this install's unit path — another installation sharing
    the unit name (a different HOME) must not answer for this data dir.
    The XDG/Windows/source paths have no service to ask: pidfile or
    not-alive, as before. ``spawn_background`` waits for the pid file to
    *exist*; this checks it means *running* — so a bare run never spawns
    a second child alongside a live one (e.g. the systemd service's)."""
    pid_path = data_dir / pid_name
    try:
        pid = int(pid_path.read_text().strip())
    except (OSError, ValueError):
        pid = 0
    if pid > 0 and pid != os.getpid():
        return _pid_alive(pid)          # the file names a candidate — probe it
    if _systemd_available():
        r = _run_cmd(["systemctl", "--user", "show", "-p", "MainPID",
                      "-p", "FragmentPath", _unit_name()])
        main = 0
        fragment = ""
        for line in (r.stdout or "").splitlines():
            if line.startswith("MainPID="):
                try:
                    main = int(line.split("=", 1)[1])
                except ValueError:
                    main = 0
            elif line.startswith("FragmentPath="):
                fragment = line.split("=", 1)[1].strip()
        if main > 0 and fragment == str(_unit_path()) and _pid_alive(main):
            return True
    return False


# -- encrypted log writer (background mode) -------------------------------------- #

_LOG_WRITER: Optional[tuple] = None   # (thread, read_fd) — start/finish pair


def start_log_writer(log_path: pathlib.Path) -> None:
    """Route this process's stdio into an **encrypted** log file.

    Creates a pipe, dups the write end onto stdin/stdout/stderr and starts
    a daemon thread that appends **per-record** encrypted lines (each
    record independently encrypted via :func:`client.vault.encrypt_record`,
    so append-only works; rotation at ~1 MiB keeping one ``.1`` is
    unchanged). The background child calls it (the POSIX grandchild does
    so inside :func:`spawn_background`; the Windows re-exec from
    ``client.main``); idempotent. :func:`finish_log_writer` drains it
    before exit.
    """
    global _LOG_WRITER
    if _LOG_WRITER is not None:
        return
    vault = Vault(load_or_create_key(log_path.parent / "vault.key"))
    r_fd, w_fd = os.pipe()
    os.dup2(w_fd, 0)
    os.dup2(w_fd, 1)
    os.dup2(w_fd, 2)
    if w_fd > 2:
        os.close(w_fd)
    # Line-buffer the redirected streams: records hit the pipe (and the
    # encrypted log) as they are printed, not at exit.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(line_buffering=True)
        except (AttributeError, OSError, ValueError):
            pass
    thread = threading.Thread(
        target=_log_writer_loop, args=(r_fd, log_path, vault),
        name="squall-log", daemon=True)
    _LOG_WRITER = (thread, r_fd)
    thread.start()


def finish_log_writer(timeout: float = 2.0) -> None:
    """Drain the log writer: close the pipe ends, join the thread."""
    global _LOG_WRITER
    if _LOG_WRITER is None:
        return
    thread, r_fd = _LOG_WRITER
    _LOG_WRITER = None
    for fd in (0, 1, 2):          # every write end → the reader sees EOF
        try:
            os.close(fd)
        except OSError:
            pass
    thread.join(timeout)
    try:
        os.close(r_fd)
    except OSError:
        pass


def _log_writer_loop(r_fd: int, log_path: pathlib.Path, vault) -> None:
    """Pipe → per-record encrypted lines in *log_path* (append-only)."""
    buf = b""
    fh = None
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        fh = log_path.open("ab")
    except OSError:
        return
    try:
        while True:
            chunk = os.read(r_fd, 65536)
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                fh = _rotate_if_needed(fh, log_path)
                # The record's own "\n" is inside the ciphertext; the
                # file-level newline separates the base64 lines.
                fh.write(encrypt_record(vault, line + b"\n") + b"\n")
                fh.flush()
            if buf.strip():
                fh.write(encrypt_record(vault, buf) + b"\n")
                fh.flush()
                buf = b""
    except OSError:
        pass
    finally:
        if fh is not None:
            try:
                fh.close()
            except OSError:
                pass


def _rotate_if_needed(fh, log_path: pathlib.Path):
    """Rotate before the next record when the cap is reached."""
    try:
        if log_path.exists() and log_path.stat().st_size >= LOG_MAX_BYTES:
            fh.close()
            rotate_log(log_path)
            return log_path.open("ab")
    except OSError:
        pass
    return fh


# -- background (daemon) --------------------------------------------------------- #

def spawn_background(data_dir: pathlib.Path, run: Callable[[], None], *,
                     log_name: str = "client.log",
                     pid_name: str = "client.pid",
                     extra_args: Optional[list[str]] = None,
                     timeout: float = PID_TIMEOUT_S,
                     quiet: bool = False) -> None:
    """Run *run()* detached from the terminal; return once it is up.

    POSIX: double fork + ``os.setsid``; the grandchild's stdio is piped
    into the encrypted log writer (:func:`start_log_writer` — per-record
    lines in ``data_dir/log_name``, rotated at ~1 MiB keeping one ``.1``)
    and it calls *run()* (which must write ``data_dir/pid_name`` —
    :func:`client.main` does) and exits. Windows: re-exec self hidden
    with ``CREATE_NO_WINDOW | DETACHED_PROCESS``; the re-exec'd process
    attaches the same encrypted writer from ``client.main``. Either way
    the parent returns once the pid file exists, and raises
    :exc:`RuntimeError` when the child never comes up.

    *quiet* suppresses the parent's "backgrounded" announcement — the
    built client's default run is silent (the appliance shape); the
    failure path still speaks (stderr).
    """
    data_dir.mkdir(parents=True, exist_ok=True)
    log_path = data_dir / log_name
    pid_path = data_dir / pid_name
    env = dict(os.environ)
    env[DAEMON_ENV] = "1"

    if _IS_WINDOWS:
        flags = 0x08000000 | 0x00000008  # CREATE_NO_WINDOW | DETACHED_PROCESS
        subprocess.Popen(_self_cmd(extra_args or []),
                         creationflags=flags,
                         stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL,
                         env=env, close_fds=True)
        _wait_for_child(pid_path, timeout, log_path)
        if not quiet:
            _announce(pid_path, log_path)
        return

    # POSIX: double fork — the grandchild belongs to init, not this shell.
    if os.fork() > 0:
        _wait_for_child(pid_path, timeout, log_path)
        if not quiet:
            _announce(pid_path, log_path)
        sys.stdout.flush()
        sys.stderr.flush()
        return  # the caller (client/main.py) exits 0 once the child is up
    os.setsid()
    if os.fork() > 0:
        os._exit(0)
    # Grandchild: stdio → the encrypted log writer (banner + methods land
    # there, not the terminal), then the caller's flow.
    sys.stdout.flush()
    sys.stderr.flush()
    os.environ[DAEMON_ENV] = "1"  # so client.main sees the background child
    # (the pid-file path keys off it)
    start_log_writer(log_path)
    try:
        run()
    finally:
        remove_pid(pid_path)
        for stream in (sys.stdout, sys.stderr):
            try:
                stream.flush()
            except (OSError, ValueError):
                pass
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

#: The autostart entries are named after the client (hostworker.service /
#: hostworker.desktop / Run HostWorker for the default name).
def _unit_name() -> str:
    return f"{client_name()}.service"


def _run_value() -> str:
    return display_name()


def _desktop_name() -> str:
    return f"{client_name()}.desktop"


def autostart(action: str, stop: bool = True) -> str:
    """``install``/``uninstall``/``status`` — returns the report text.

    Windows: the HKCU Run key. Linux: a systemd user unit when
    ``/run/systemd/system`` exists, else an XDG autostart desktop entry.

    ``uninstall``'s *stop* (systemd path only): ``True`` (default) also
    stops the running service (``systemctl --user disable --now``); pass
    ``False`` when the caller IS that service and is about to exit —
    unregister without the stop job (a ``--now`` job would wait for this
    very process, deadlocking the teardown). The Windows/XDG paths have
    no running-service concept; *stop* is accepted and ignored there.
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
    if action == "uninstall":
        return table[action](stop)
    return table[action]()


# -- Windows (winreg imported lazily — Windows-only module) ---------------------- #

def _win_install() -> str:
    import winreg
    cmd = autostart_command()
    value = _run_value()
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0,
                            winreg.KEY_READ) as key:
            try:
                existing, _ = winreg.QueryValueEx(key, value)
            except FileNotFoundError:
                existing = None
    except FileNotFoundError:
        existing = None    # no Run key yet — install creates it
    if existing == cmd:
        # Idempotent short-circuit: the bare run must not re-write (or
        # re-signal) anything when the entry already points here.
        return (f"autostart already installed: "
                f"HKCU\\{RUN_KEY} '{value}' = {cmd}")
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, RUN_KEY, 0,
                            winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, value, 0, winreg.REG_SZ, cmd)
    return f"autostart installed: HKCU\\{RUN_KEY} '{value}' = {cmd}"


def _win_uninstall(stop: bool = True) -> str:   # *stop* unused (no service)
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0,
                            winreg.KEY_ALL_ACCESS) as key:
            winreg.DeleteValue(key, _run_value())
    except FileNotFoundError:
        return f"autostart not installed (no '{_run_value()}' in HKCU Run)"
    return f"autostart removed: HKCU\\{RUN_KEY} '{_run_value()}'"


def _win_status() -> str:
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
            value, _ = winreg.QueryValueEx(key, _run_value())
    except FileNotFoundError:
        return "autostart: not installed (HKCU Run key absent)"
    return f"autostart: installed — HKCU Run '{_run_value()}' = {value}"


# -- Linux: systemd user unit (preferred) ----------------------------------------- #

def _systemd_available() -> bool:
    return pathlib.Path("/run/systemd/system").is_dir()


def _unit_path() -> pathlib.Path:
    return pathlib.Path.home() / ".config" / "systemd" / "user" / _unit_name()


def _unit_text() -> str:
    # ExecStart double-forks (the parent exits once the child has written
    # client.pid) — Type=forking + PIDFile make systemd track the real
    # worker instead of the exited parent: status/stop/restart honest.
    return (
        "[Unit]\n"
        f"Description={display_name()} (storm-fleet worker)\n"
        "\n"
        "[Service]\n"
        f"ExecStart={autostart_command()}\n"
        "Type=forking\n"
        f"PIDFile={resolve_data_dir() / 'client.pid'}\n"
        "Restart=on-failure\n"
        "RestartSec=5\n"
        "\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )


def _run_cmd(argv: list[str], timeout: float = 15.0
             ) -> subprocess.CompletedProcess:
    """systemctl/loginctl helper — a test seam (fake it on a headless box).

    A wedged user bus must not stall the run (``enable --now`` can wait
    on this very process under ``Type=forking``): on timeout, report a
    failed CompletedProcess so callers degrade to their best-effort
    warnings instead of blocking."""
    try:
        return subprocess.run(argv, capture_output=True, text=True,
                              timeout=timeout)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(
            argv, 1, "", f"timed out after {timeout:g}s")


def _linger_enabled() -> Optional[bool]:
    """loginctl's Linger for this user; ``None`` when loginctl is absent."""
    r = _run_cmd(["loginctl", "show-user", os.environ.get("USER", ""),
                  "-p", "Linger"])
    if r.returncode != 0:
        return None
    return "Linger=yes" in r.stdout


def _systemd_install() -> str:
    unit = _unit_path()
    wants = unit.parent / "default.target.wants" / unit.name
    text = _unit_text()
    if unit.exists() and wants.exists():
        try:
            current = unit.read_text(encoding="utf-8")
        except OSError:
            current = None
        if current == text:
            # Idempotent short-circuit: installed AND enabled AND current
            # — zero systemctl calls (a bare run under Type=forking must
            # not wait on 'enable --now', whose start job is this very
            # run's fork). A stale unit (moved executable / renamed
            # client) is refreshed in place — the wants symlink already
            # enables it, so no --now stall.
            return f"autostart already installed: {unit} (systemd --user)"
        unit.write_text(text, encoding="utf-8")
        _run_cmd(["systemctl", "--user", "daemon-reload"])
        return f"autostart updated: {unit} (systemd --user)"
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text(text, encoding="utf-8")
    _run_cmd(["systemctl", "--user", "daemon-reload"])
    r = _run_cmd(["systemctl", "--user", "enable", "--now", _unit_name()])
    lines = [f"autostart installed: {unit} (systemd --user)"]
    if r.returncode != 0:
        lines.append("note: 'systemctl --user enable --now' failed — the "
                     "unit file is in place; enable it manually (no "
                     "systemd user bus?)")
    if _linger_enabled() is False:
        lines.append(_LINGER_HINT)
    return "\n".join(lines)


def _systemd_uninstall(stop: bool = True) -> str:
    unit = _unit_path()
    argv = ["systemctl", "--user", "disable"]
    if stop:
        argv.append("--now")
    _run_cmd(argv + [_unit_name()])
    unit.unlink(missing_ok=True)
    _run_cmd(["systemctl", "--user", "daemon-reload"])
    return f"autostart removed: {unit} (systemd --user)"


def _systemd_status() -> str:
    unit = _unit_path()
    r = _run_cmd(["systemctl", "--user", "is-enabled", _unit_name()])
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
    return pathlib.Path.home() / ".config" / "autostart" / _desktop_name()


def _desktop_text() -> str:
    return (
        "[Desktop Entry]\n"
        "Type=Application\n"
        f"Name={display_name()}\n"
        f"Exec={autostart_command()}\n"
        "Terminal=false\n"
        "X-GNOME-Autostart-enabled=true\n"
    )


def _desktop_install() -> str:
    path = _desktop_path()
    text = _desktop_text()
    if path.exists():
        try:
            current = path.read_text(encoding="utf-8")
        except OSError:
            current = None
        if current == text:
            return f"autostart already installed: {path} (XDG autostart)"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return f"autostart installed: {path} (XDG autostart)"


def _desktop_uninstall(stop: bool = True) -> str:  # *stop* unused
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
