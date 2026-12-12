"""Where files go, read from the environment.

Four variables, and exactly one of them set:

- ``MILLIFRAME_UNIX_SOCKET``: the socket of your own server (``mf-server --unix PATH`` in a ``--network=none``
  container, with the socket's folder mounted). Nothing leaves the machine.
- ``MILLIFRAME_SERVER_URL``: the address of your own server over TCP, such as ``http://127.0.0.1:8080``.
- ``MILLIFRAME_CLI``: the Milliframe CLI (``mf``) on this machine, by its path or its name on ``PATH``. It runs
  the packs that ``MILLIFRAME_PACKS`` names (pack files, or folders of them, separated as ``PATH`` is) under the
  licence that ``MILLIFRAME_LICENSE`` names, if they need one. Nothing leaves the machine, and no server runs.
- ``MILLIFRAME_API_KEY``: the Milliframe Cloud API (``MILLIFRAME_BASE_URL`` points it elsewhere, as in the SDK).

Two of them at once is refused: each sends your files to a different place, and the guard does not guess which.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Mapping

from milliframe import Client, SubprocessMfBackend

from .errors import GuardConfigError

ENV_UNIX_SOCKET = "MILLIFRAME_UNIX_SOCKET"
ENV_SERVER_URL = "MILLIFRAME_SERVER_URL"
ENV_CLI = "MILLIFRAME_CLI"
ENV_API_KEY = "MILLIFRAME_API_KEY"
ENV_BASE_URL = "MILLIFRAME_BASE_URL"
ENV_PACKS = "MILLIFRAME_PACKS"
ENV_LICENSE = "MILLIFRAME_LICENSE"

#: A signed pack's file name ends so: a folder in ``MILLIFRAME_PACKS`` gives every such file in it.
PACK_SUFFIX = ".mfpack"

NO_DESTINATION = (
    "Say where files go: set MILLIFRAME_UNIX_SOCKET to your own server's socket, MILLIFRAME_SERVER_URL to its "
    "address, MILLIFRAME_CLI to the Milliframe CLI on this machine, or MILLIFRAME_API_KEY for the Milliframe Cloud API."
)


def cli_packs(value: str) -> list[Path]:
    """The pack files ``MILLIFRAME_PACKS`` names: each file as given, each folder's ``.mfpack`` files by name."""
    packs: list[Path] = []
    for raw in value.split(os.pathsep):
        if not raw.strip():
            continue
        place = Path(raw.strip()).expanduser()
        if place.is_dir():
            found = sorted(path for path in place.iterdir() if path.name.endswith(PACK_SUFFIX) and path.is_file())
            if not found:
                raise GuardConfigError(f"{ENV_PACKS} names a folder with no {PACK_SUFFIX} file in it ({place.name}).")
            packs.extend(found)
        elif place.is_file():
            packs.append(place)
        else:
            raise GuardConfigError(f"{ENV_PACKS} names {place.name}, which is neither a pack file nor a folder.")
    if not packs:
        raise GuardConfigError(f"{ENV_CLI} runs the packs {ENV_PACKS} names: set it to the pack files, or to their folder.")
    return packs


def client_from_env(environ: Mapping[str, str] | None = None, *, timeout: float | None = None) -> Client:
    """A ``milliframe.Client`` for the one destination the environment names."""
    env = os.environ if environ is None else environ
    names = (ENV_UNIX_SOCKET, ENV_SERVER_URL, ENV_CLI, ENV_API_KEY)
    values = {name: (env.get(name) or "").strip() for name in names}
    chosen = [name for name, value in values.items() if value]
    if len(chosen) > 1:
        raise GuardConfigError(
            f"{' and '.join(chosen)} are both set. Each sends your files to a different place: keep one of them."
        )
    if not chosen:
        raise GuardConfigError(NO_DESTINATION)
    if values[ENV_CLI]:
        license_path = (env.get(ENV_LICENSE) or "").strip()
        backend = SubprocessMfBackend(
            packs=cli_packs(env.get(ENV_PACKS) or ""),
            mf_bin=values[ENV_CLI],
            license_path=license_path or None,
            **({} if timeout is None else {"timeout": timeout}),
        )
        return Client(runtime="local_nano", local_backend=backend)
    extra = {} if timeout is None else {"timeout": timeout}
    if values[ENV_UNIX_SOCKET]:
        return Client.from_local_server(unix_socket=values[ENV_UNIX_SOCKET], **extra)
    if values[ENV_SERVER_URL]:
        return Client.from_local_server(values[ENV_SERVER_URL], **extra)
    base_url = (env.get(ENV_BASE_URL) or "").strip() or None
    return Client(api_key=values[ENV_API_KEY], base_url=base_url, **extra)
