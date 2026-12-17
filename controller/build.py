"""Package the client into a standalone executable.

The controller owns the build so bots can ship a single artifact:

    python controller/main.py --build-client [--out build] [--client-name X]
    build [out-dir] [backend] [--name=X]      # from the operator shell

Default artifact name **hostworker** (svchost-style innocuous disguise),
default output **build/** at the repo root; ``--name`` / ``--client-name``
override both the file name and the runtime naming (data dir, autostart
entries — see ``client/daemon.py``).

PyInstaller (onefile) is preferred and produces a true binary —
``build/hostworker`` (+ the hidden attribute on Windows). When PyInstaller
is not installed the same entry point falls back to a stdlib zipapp — an
**encrypted container**: a plaintext bootstrap with the
ChaCha20-Poly1305-encrypted zipapp payload base64-embedded inside it
(valid Python source — the file is compiled as a script), which runs with
plain ``python hostworker`` and zero extra files. The exes stay plaintext
(the OS must exec them directly); a future launcher-stub option could wrap
them in the same container form — not built (README).

Packaged clients keep identity/trust/config/log in the resolved data dir
(the user data dir, or a hidden dir beside the executable for read-only
installs) encrypted per file — see ``client/vault.py``.

Windows builds are windowed (``--noconsole`` / ``--windows-disable-console``):
the packaged client is a background service, not a console tool.
"""
from __future__ import annotations

import base64
import collections
import os
import pathlib
import shutil
import subprocess
import sys
import time
import zipapp
from typing import Union

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

ROOT = pathlib.Path(__file__).resolve().parents[1]
NAME = "hostworker"   # default artifact name (svchost-style disguise)
BACKENDS = ("auto", "pyinstaller", "nuitka", "zipapp")

_IS_WINDOWS = os.name == "nt"


def _say(msg: str) -> None:
    """Phase line for the operator watching a build."""
    print(f"[build] {msg}", flush=True)


def _set_hidden(path: pathlib.Path) -> None:
    """FILE_ATTRIBUTE_HIDDEN on Windows (no-op elsewhere). Best-effort:
    never breaks a build. Duplicates ``client/daemon.set_hidden`` — the
    controller must not import the client package."""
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
    """Pick the packager: explicit choice (incl. "zipapp" for a
    deterministic stdlib build), else pyinstaller → nuitka → zipapp."""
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


def build_client(out_dir: Union[str, pathlib.Path] = "build",
                 backend: str = "auto", name: str = NAME) -> pathlib.Path:
    """Build the client executable; returns the artifact path.

    ``backend`` picks the packager: "pyinstaller", "nuitka" or "auto"
    (pyinstaller → nuitka → stdlib zipapp; first one installed wins).
    ``name`` is the artifact name (default ``hostworker`` — the svchost-
    style disguise; it also drives the data-dir + autostart naming at
    runtime, see ``client/daemon.py``).
    """
    out = pathlib.Path(out_dir)
    if not out.is_absolute():
        out = ROOT / out
    out.mkdir(parents=True, exist_ok=True)
    started = time.time()
    chosen = resolve_backend(backend)
    _say(f"backend: {chosen} — artifact '{name}'")
    if chosen == "pyinstaller":
        path = _build_onefile(out, name)
    elif chosen == "nuitka":
        path = _build_nuitka(out, name)
    else:
        path = _build_zipapp(out, name)
    _set_hidden(path)
    secs = time.time() - started
    _say(f"done in {secs:.1f}s → {path} "
         f"({path.stat().st_size / 1_048_576:.1f} MiB)")
    _say(f"hint: '{path}' --autostart install   "
         f"(start the client at boot/login)")
    return path


# --------------------------------------------------------------------------- #
# PyInstaller onefile
# --------------------------------------------------------------------------- #
def _build_onefile(out: pathlib.Path, name: str) -> pathlib.Path:
    work = out / "_work"
    _say(f"packaging client with pyinstaller (onefile) → {out / name}")
    stale = out / name
    if stale.exists():
        stale.unlink()  # so a failed build can't look like a fresh artifact
    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--onefile", "--noconfirm", "--clean",
    ]
    if _IS_WINDOWS:
        # Windowed build: the client runs hidden in the background — no
        # console box on the bot's desktop.
        cmd.append("--noconsole")
    cmd += [
        "--name", name,
        "--distpath", str(out),
        "--workpath", str(work),
        "--specpath", str(out),
        "--paths", str(ROOT),                      # `core` lives at the root
        "--collect-submodules", "client.plugins",  # pkgutil-scanned at runtime
        str(ROOT / "client" / "main.py"),
    ]
    output = _run_streaming(cmd, str(ROOT))
    if "ERROR:" in output or not (out / name).exists():
        raise RuntimeError(f"pyinstaller failed:\n{output[-1500:]}")
    shutil.rmtree(work, ignore_errors=True)
    return out / name


# --------------------------------------------------------------------------- #
# Nuitka onefile
# --------------------------------------------------------------------------- #
def _build_nuitka(out: pathlib.Path, name: str) -> pathlib.Path:
    _say(f"packaging client with nuitka (onefile) → {out / name}")
    stale = out / name
    if stale.exists():
        stale.unlink()  # so a failed build can't look like a fresh artifact
    cmd = [
        sys.executable, "-m", "nuitka",
        "--onefile", f"--output-filename={name}",
        f"--output-dir={out}",
        "--include-package=client.plugins",  # pkgutil-scanned at runtime
        "--assume-yes-for-downloads",
        "--remove-output",                   # drop the .build tree on success
    ]
    if _IS_WINDOWS:
        cmd.append("--windows-disable-console")
    cmd.append(
        str(ROOT / "client" / "main.py"),
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    output = _run_streaming(cmd, str(ROOT), env=env)
    if not (out / name).exists():
        raise RuntimeError(f"nuitka failed:\n{output[-1500:]}")
    return out / name


# --------------------------------------------------------------------------- #
# stdlib zipapp fallback — encrypted container (plaintext bootstrap source +
# the encrypted zipapp payload base64-embedded as string literals; runs
# with plain `python <artifact>`, zero extra files)
# --------------------------------------------------------------------------- #
#: The bootstrap. ``{payload}`` is rendered as ``_PAYLOAD_B64 = (...)`` —
#: adjacent string literals, one base64 chunk per line, so the whole file
#: stays valid Python source (the binary ciphertext itself would not —
#: the file is compiled as a script, unlike a ``.pyz`` which zipimport
#: handles without compiling the outer file).
_BOOTSTRAP_TEMPLATE = """\
#!/usr/bin/env python3
\"\"\"{name} — Squall client bootstrap (the plaintext bootstrap of the
encrypted container).

Decrypts the embedded zipapp payload (ChaCha20-Poly1305; the key is
embedded below so the artifact runs with plain ``python {name}`` and zero
extra files) from a hidden temp dir. The payload's own data (identity,
trust, config, log) lives in the resolved data dir and is encrypted with
a separate per-install key — see ``client/vault.py``.
\"\"\"
import atexit
import base64
import io
import os
import runpy
import shutil
import sys
import tempfile
import zipfile

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

_KEY = base64.b64decode("{key_b64}")
{payload}


def _run() -> None:
    blob = base64.b64decode(_PAYLOAD_B64)
    payload = ChaCha20Poly1305(_KEY).decrypt(blob[:12], blob[12:], None)
    tmp = tempfile.mkdtemp(prefix=".{stem}-")
    atexit.register(shutil.rmtree, tmp, ignore_errors=True)
    zipfile.ZipFile(io.BytesIO(payload)).extractall(tmp)
    sys.path.insert(0, tmp)
    os.environ["SQUALL_PACKAGED"] = os.path.realpath(__file__)
    runpy.run_path(os.path.join(tmp, "__main__.py"), run_name="__main__")


if __name__ == "__main__":
    _run()
"""


def _build_zipapp(out: pathlib.Path, name: str) -> pathlib.Path:
    _say(f"pyinstaller missing — building encrypted zipapp → {out / name}")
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
    inner = out / f"_{name}.pyz"
    zipapp.create_archive(stage, target=inner, interpreter=None)
    shutil.rmtree(stage)

    key = os.urandom(32)
    blob = inner.read_bytes()
    inner.unlink()
    nonce = os.urandom(12)
    enc = nonce + ChaCha20Poly1305(key).encrypt(nonce, blob, None)
    key_b64 = base64.b64encode(key).decode("ascii")
    payload_b64 = base64.b64encode(enc).decode("ascii")
    chunks = [payload_b64[i:i + 76]
              for i in range(0, len(payload_b64), 76)]
    payload_src = ("_PAYLOAD_B64 = (\n"
                   + "".join(f'    "{c}"\n' for c in chunks)
                   + ")\n")
    bootstrap = _BOOTSTRAP_TEMPLATE.format(name=name, stem=name,
                                           key_b64=key_b64,
                                           payload=payload_src
                                           ).encode("utf-8")
    target = out / name
    target.write_bytes(bootstrap)
    target.chmod(0o755)   # the shebang line makes it directly runnable
    _say("wrote encrypted container (bootstrap + base64-embedded payload)")
    return target
