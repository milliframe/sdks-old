"""Where files go, read from the environment.

Three variables, and exactly one of them set:

- ``MILLIFRAME_UNIX_SOCKET``: the socket of your own server (``mf-server --unix PATH`` in a ``--network=none``
  container, with the socket's folder mounted). Nothing leaves the machine.
- ``MILLIFRAME_SERVER_URL``: the address of your own server over TCP, such as ``http://127.0.0.1:8080``.
- ``MILLIFRAME_API_KEY``: the Milliframe Cloud API (``MILLIFRAME_BASE_URL`` points it elsewhere, as in the SDK).

Two of them at once is refused: each sends your files to a different place, and the guard does not guess which.
"""

from __future__ import annotations

import os
from typing import Mapping

from milliframe import Client

from .errors import GuardConfigError

ENV_UNIX_SOCKET = "MILLIFRAME_UNIX_SOCKET"
ENV_SERVER_URL = "MILLIFRAME_SERVER_URL"
ENV_API_KEY = "MILLIFRAME_API_KEY"
ENV_BASE_URL = "MILLIFRAME_BASE_URL"

NO_DESTINATION = (
    "Say where files go: set MILLIFRAME_UNIX_SOCKET to your own server's socket, MILLIFRAME_SERVER_URL to its "
    "address, or MILLIFRAME_API_KEY for the Milliframe Cloud API."
)


def client_from_env(environ: Mapping[str, str] | None = None, *, timeout: float | None = None) -> Client:
    """A ``milliframe.Client`` for the one destination the environment names."""
    env = os.environ if environ is None else environ
    values = {name: (env.get(name) or "").strip() for name in (ENV_UNIX_SOCKET, ENV_SERVER_URL, ENV_API_KEY)}
    chosen = [name for name, value in values.items() if value]
    if len(chosen) > 1:
        raise GuardConfigError(
            f"{' and '.join(chosen)} are both set. Each sends your files to a different place: keep one of them."
        )
    if not chosen:
        raise GuardConfigError(NO_DESTINATION)
    extra = {} if timeout is None else {"timeout": timeout}
    if values[ENV_UNIX_SOCKET]:
        return Client.from_local_server(unix_socket=values[ENV_UNIX_SOCKET], **extra)
    if values[ENV_SERVER_URL]:
        return Client.from_local_server(values[ENV_SERVER_URL], **extra)
    base_url = (env.get(ENV_BASE_URL) or "").strip() or None
    return Client(api_key=values[ENV_API_KEY], base_url=base_url, **extra)
