"""Package the client into a standalone executable.

The controller owns the build so bots can ship a single artifact:

    python controller/main.py --build-client [--out dist]
    build [out-dir]                # from the operator shell

PyInstaller (onefile) is preferred and produces a true binary —
``dist/squall-client``. When PyInstaller is not installed the same entry
point falls back to a stdlib zipapp (``dist/squall-client.pyz``), which
still runs anywhere a ``python3`` interpreter exists. Packaged clients keep
their identity/trust/config in ``<exe dir>/data`` instead of the source
tree's ``client/data`` (see ``client/main.py``).

Windows builds are windowed (``--noconsole`` / ``--windows-disable-console``):
the packaged client is a background service, not a console tool.
"""
from __future__ import annotations

import collections
import os
import pathlib
import shutil
import subprocess
import sys
import time
import zipapp
from typing import Union

ROOT = pathlib.Path(__file__).resolve().parents[1]
NAME = "squall-client"
BACKENDS = ("auto", "pyinstaller", "nuitka")


def _say(msg: str) -> None:
    """Phase line for the operator watching a build."""
    print(f"[build] {msg}", flush=True)


def _run_streaming(cmd: list[str], cwd: str,
                   env: dict[str, str] | None = None) -> str:
    """Run *cmd* with its output teed to stdout; returns the output tail.

    PyInstaller reports its phases on stdout/stderr; forwarding them live is
    what makes the build watchable instead of a silent pause.
    """
    tail: collections.deque[str] = collections.deque(maxlen=400)
    with subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True,
                          bufsize=1, env=env) as proc:
        for raw in proc.stdout:
            line = raw.rstrip("\n")
            tail.append(line)
            sys.stdout.write(line + "\n")
            sys.stdout.flush()
        proc.wait()
    return "\n".join(tail)


def pyinstaller_available() -> bool:
    try:
        import PyInstaller  # noqa: F401
    except ImportError:
        return False
    return True


def nuitka_available() -> bool:
    try:
        import nuitka  # noqa: F401
    except ImportError:
        return False
    return True


def resolve_backend(backend: str = "auto") -> str:
    """Pick the packager: explicit choice, else pyinstaller → nuitka → zipapp."""
    choice = (backend or "auto").lower()
    if choice not in BACKENDS:
        raise ValueError(f"unknown backend {backend!r} — "
                         f"choose from {', '.join(BACKENDS)}")
    if choice == "auto":
        if pyinstaller_available():
            return "pyinstaller"
        if nuitka_available():
            return "nuitka"
        return "zipapp"
    if choice == "pyinstaller" and not pyinstaller_available():
        raise RuntimeError("pyinstaller not installed — pip install pyinstaller")
    if choice == "nuitka" and not nuitka_available():
        raise RuntimeError("nuitka not installed — pip install nuitka")
    return choice


def build_client(out_dir: Union[str, pathlib.Path] = "dist",
                 backend: str = "auto") -> pathlib.Path:
    """Build the client executable; returns the artifact path.

    ``backend`` picks the packager: "pyinstaller", "nuitka" or "auto"
    (pyinstaller → nuitka → stdlib zipapp; first one installed wins).
    """
    out = pathlib.Path(out_dir)
    if not out.is_absolute():
        out = ROOT / out
    out.mkdir(parents=True, exist_ok=True)
    started = time.time()
    chosen = resolve_backend(backend)
    _say(f"backend: {chosen}")
    if chosen == "pyinstaller":
        path = _build_onefile(out)
    elif chosen == "nuitka":
        path = _build_nuitka(out)
    else:
        path = _build_zipapp(out)
    secs = time.time() - started
    _say(f"done in {secs:.1f}s → {path} "
         f"({path.stat().st_size / 1_048_576:.1f} MiB)")
    _say(f"hint: '{path}' --autostart install   "
         f"(start the client at boot/login)")
    return path


# --------------------------------------------------------------------------- #
# PyInstaller onefile
# --------------------------------------------------------------------------- #
def _build_onefile(out: pathlib.Path) -> pathlib.Path:
    work = out / "_work"
    _say(f"packaging client with pyinstaller (onefile) → {out / NAME}")
    stale = out / NAME
    if stale.exists():
        stale.unlink()  # so a failed build can't look like a fresh artifact
    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--onefile", "--noconfirm", "--clean",
    ]
    if os.name == "nt":
        # Windowed build: the client runs hidden in the background — no
        # console box on the bot's desktop.
        cmd.append("--noconsole")
    cmd += [
        "--name", NAME,
        "--distpath", str(out),
        "--workpath", str(work),
        "--specpath", str(out),
        "--paths", str(ROOT),                      # `core` lives at the root
        "--collect-submodules", "client.plugins",  # pkgutil-scanned at runtime
        str(ROOT / "client" / "main.py"),
    ]
    output = _run_streaming(cmd, str(ROOT))
    if "ERROR:" in output or not (out / NAME).exists():
        raise RuntimeError(f"pyinstaller failed:\n{output[-1500:]}")
    shutil.rmtree(work, ignore_errors=True)
    return out / NAME


# --------------------------------------------------------------------------- #
# Nuitka onefile
# --------------------------------------------------------------------------- #
def _build_nuitka(out: pathlib.Path) -> pathlib.Path:
    _say(f"packaging client with nuitka (onefile) → {out / NAME}")
    stale = out / NAME
    if stale.exists():
        stale.unlink()  # so a failed build can't look like a fresh artifact
    cmd = [
        sys.executable, "-m", "nuitka",
        "--onefile", f"--output-filename={NAME}",
        f"--output-dir={out}",
        "--include-package=client.plugins",  # pkgutil-scanned at runtime
        "--assume-yes-for-downloads",
        "--remove-output",                   # drop the .build tree on success
    ]
    if os.name == "nt":
        cmd.append("--windows-disable-console")
    cmd.append(
        str(ROOT / "client" / "main.py"),
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    output = _run_streaming(cmd, str(ROOT), env=env)
    if not (out / NAME).exists():
        raise RuntimeError(f"nuitka failed:\n{output[-1500:]}")
    return out / NAME


# --------------------------------------------------------------------------- #
# stdlib zipapp fallback
# --------------------------------------------------------------------------- #
def _build_zipapp(out: pathlib.Path) -> pathlib.Path:
    _say(f"pyinstaller missing — building zipapp → {out / (NAME + '.pyz')}")
    stage = out / "_stage"
    if stage.exists():
        shutil.rmtree(stage)
    stage.mkdir(parents=True)
    ignore = shutil.ignore_patterns("__pycache__", "data", "*.pyc")
    for pkg in ("core", "client"):
        _say(f"staging {pkg}/")
        shutil.copytree(ROOT / pkg, stage / pkg, ignore=ignore)
    (stage / "__main__.py").write_text(
        "from client.main import main\n"
        "\n"
        "if __name__ == '__main__':\n"
        "    main()\n"
    )
    _say("writing __main__.py")
    target = out / f"{NAME}.pyz"
    zipapp.create_archive(stage, target=target,
                          interpreter="/usr/bin/env python3")
    shutil.rmtree(stage)
    return target
