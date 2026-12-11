"""Writing a redacted PDF without losing a file that was already there."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Mapping, Sequence

from .errors import InputRefusedError

ENV_ALLOWED_DIRS = "MILLIFRAME_ALLOWED_DIRS"


class FilePolicy:
    """Where a tool driven by a model may read and write files.

    With no folders named, anywhere this process can (a read is still held to the kind of file each check takes, so a
    key or a config file is never sent). With folders named, only inside them, after symlinks and ``..`` are resolved.
    """

    def __init__(self, allowed: Sequence[str | os.PathLike[str]] = ()) -> None:
        self.allowed = tuple(Path(folder).expanduser().resolve() for folder in allowed if str(folder).strip())

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> FilePolicy:
        """Folders from ``MILLIFRAME_ALLOWED_DIRS``, separated as ``PATH`` is (``:``, or ``;`` on Windows)."""
        env = os.environ if environ is None else environ
        return cls((env.get(ENV_ALLOWED_DIRS) or "").split(os.pathsep))

    def _inside(self, path: Path) -> bool:
        return not self.allowed or any(path == folder or folder in path.parents for folder in self.allowed)

    def readable(self, raw: str | os.PathLike[str]) -> Path:
        path = Path(raw).expanduser().resolve()
        if not self._inside(path):
            raise InputRefusedError(f"{path.name} is outside the folders this tool may read ({ENV_ALLOWED_DIRS}).")
        return path

    def writable(self, raw: str | os.PathLike[str]) -> Path:
        path = Path(raw).expanduser()
        parent = path.parent.resolve()
        target = parent / path.name
        if not self._inside(target):
            raise InputRefusedError(f"{path.name} is outside the folders this tool may write ({ENV_ALLOWED_DIRS}).")
        if not parent.is_dir():
            raise InputRefusedError(f"The folder for {path.name} does not exist.")
        return target


def redacted_path(source: str | os.PathLike[str]) -> Path:
    """Where a redacted copy of ``source`` goes by default: beside it, ``name.redacted.pdf``."""
    path = Path(source)
    stem = path.name[:-4] if path.name.lower().endswith(".pdf") else path.name
    return path.with_name(f"{stem}.redacted.pdf")


def write_new(path: str | os.PathLike[str], data: bytes, *, overwrite: bool = False) -> Path:
    """Write ``data`` to ``path``. Without ``overwrite`` the file is created here or not at all: one that exists,
    or appears meanwhile, is kept and :class:`InputRefusedError` says so. With it, the file is replaced whole, never
    left half written."""
    target = Path(path)
    if not overwrite:
        try:
            descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        except FileExistsError as err:
            raise InputRefusedError(f"{target.name} already exists. Choose another path or allow overwriting.") from err
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
        return target
    handle, temporary = tempfile.mkstemp(dir=target.parent, prefix=".redacting-", suffix=".pdf")
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
        os.replace(temporary, target)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
    return target
