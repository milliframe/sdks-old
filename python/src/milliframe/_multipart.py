"""Reading an answer in parts (``multipart/form-data``, RFC 7578).

A self-hosted server asked for the payload a pack hands on answers in parts: the event, then the payload.
This reader takes such a body exactly as RFC 2046 writes one, with the standard library alone, and refuses
whatever it cannot read that way: a body cut short, a part without its disposition, two parts of one name.
Nothing is guessed, so a body that reads at all reads as it was written.
"""

from __future__ import annotations

from dataclasses import dataclass, field

_TOKEN_CHARS = frozenset("!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
_BOUNDARY_CHARS = frozenset("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'()+_,-./:=? ")


class MultipartError(ValueError):
    """A body that is not ``multipart/form-data`` this reader can read exactly."""


@dataclass(frozen=True)
class Part:
    """One part of an answer in parts."""

    name: str
    filename: str | None
    content_type: str | None
    data: bytes = field(repr=False)


def _parameters(text: str) -> tuple[str, dict[str, str]]:
    """A header value of the form ``value; name=token; name="quoted"``: its value and its parameters (names in lower case)."""
    pieces: list[str] = []
    current: list[str] = []
    quoted = escaped = False
    for char in text:
        if escaped:
            escaped = False
        elif quoted and char == "\\":
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif char == ";" and not quoted:
            pieces.append("".join(current))
            current = []
            continue
        current.append(char)
    if quoted:
        raise MultipartError(f"An unclosed quoted string in {text!r}.")
    pieces.append("".join(current))
    value = pieces[0].strip()
    parameters: dict[str, str] = {}
    for piece in pieces[1:]:
        name, equals, raw = piece.strip().partition("=")
        name = name.strip().lower()
        raw = raw.strip()
        if not equals or not name or any(char not in _TOKEN_CHARS for char in name):
            raise MultipartError(f"{piece.strip()!r} is no parameter.")
        if raw.startswith('"'):
            if len(raw) < 2 or not raw.endswith('"'):
                raise MultipartError(f"{piece.strip()!r} is no parameter.")
            unquoted: list[str] = []
            pending = False
            for char in raw[1:-1]:
                if pending:
                    unquoted.append(char)
                    pending = False
                elif char == "\\":
                    pending = True
                elif char == '"':
                    raise MultipartError(f"{piece.strip()!r} is no parameter.")
                else:
                    unquoted.append(char)
            raw = "".join(unquoted)
        elif not raw or any(char not in _TOKEN_CHARS for char in raw):
            raise MultipartError(f"{piece.strip()!r} is no parameter.")
        if name in parameters:
            raise MultipartError(f"The parameter {name} is given twice in {text!r}.")
        parameters[name] = raw
    return value, parameters


def form_data_boundary(content_type: str | None) -> str | None:
    """The boundary of a ``multipart/form-data`` media type; ``None`` for any other type (or none)."""
    if not content_type or content_type.split(";", 1)[0].strip().lower() != "multipart/form-data":
        return None
    _, parameters = _parameters(content_type)
    boundary = parameters.get("boundary")
    if (
        boundary is None
        or not 1 <= len(boundary) <= 70
        or boundary.endswith(" ")
        or any(char not in _BOUNDARY_CHARS for char in boundary)
    ):
        raise MultipartError(f"{content_type!r} names no boundary RFC 2046 allows.")
    return boundary


def _part(raw: bytes) -> Part:
    head, separator, data = raw.partition(b"\r\n\r\n")
    if not separator:
        raise MultipartError("A part has no empty line after its headers.")
    try:
        lines = head.decode("ascii").split("\r\n")
    except UnicodeDecodeError as err:
        raise MultipartError("A part's headers are not ASCII.") from err
    headers: dict[str, str] = {}
    for line in lines:
        name, colon, value = line.partition(":")
        name = name.strip().lower()
        if not colon or not name or line[:1] in (" ", "\t") or any(char not in _TOKEN_CHARS for char in name):
            raise MultipartError(f"{line!r} is no header.")
        if name in headers:
            raise MultipartError(f"A part states {name} twice.")
        headers[name] = value.strip()
    disposition = headers.get("content-disposition")
    if disposition is None:
        raise MultipartError("A part has no Content-Disposition.")
    kind, parameters = _parameters(disposition)
    if kind.lower() != "form-data" or "name" not in parameters:
        raise MultipartError(f"{disposition!r} is not the disposition of a named form-data part.")
    return Part(
        name=parameters["name"],
        filename=parameters.get("filename"),
        content_type=headers.get("content-type"),
        data=data,
    )


def read_form_data(body: bytes, boundary: str) -> list[Part]:
    """The parts of a ``multipart/form-data`` body, in order.

    A preamble before the first delimiter and an epilogue after the close delimiter are allowed and skipped, as RFC 2046
    has it. Raises :class:`MultipartError` for a body that does not open with a delimiter, ends before its close
    delimiter, holds no part, or holds two parts of one name.
    """
    dash = b"--" + boundary.encode("ascii")
    delimiter = b"\r\n" + dash
    if body.startswith(dash):
        position = len(dash)
    else:
        found = body.find(delimiter)
        if found < 0:
            raise MultipartError("The body holds no delimiter of its boundary.")
        position = found + len(delimiter)
    parts: list[Part] = []
    while True:
        if body.startswith(b"--", position):
            if not parts:
                raise MultipartError("The body closes before its first part.")
            return parts
        # Transport padding, then the line end of the delimiter.
        while body[position : position + 1] in (b" ", b"\t"):
            position += 1
        if not body.startswith(b"\r\n", position):
            raise MultipartError("A delimiter is not followed by the end of its line.")
        start = position + 2
        end = body.find(delimiter, start)
        if end < 0:
            raise MultipartError("The body ends before its close delimiter.")
        part = _part(body[start:end])
        if any(earlier.name == part.name for earlier in parts):
            raise MultipartError(f"Two parts are named {part.name!r}.")
        parts.append(part)
        position = end + len(delimiter)
