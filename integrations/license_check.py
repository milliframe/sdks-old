"""Licence gate for the integrations: our packages are Apache-2.0, and nothing they install is GPL or AGPL.

Run with the integrations' test environment (it holds every framework they plug into and all that those install):
`make license-check` does. The npm lock of the TypeScript package is held the same way.
"""

from __future__ import annotations

import importlib.metadata
import json
import re
import sys
import tomllib
from pathlib import Path

BANNED = re.compile(r"(?<![A-Za-z])A?GPL", re.I)
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
PYTHON_PACKAGES = ("guard", "mcp", "langchain", "llamaindex")
NPM_PACKAGES = ("agent-frameworks/vercel-ai-sdk",)


def main() -> int:
    errors: list[str] = []
    licence = (ROOT / "LICENSE").read_text(encoding="utf-8")
    for folder in PYTHON_PACKAGES + NPM_PACKAGES:
        copy = HERE / folder / "LICENSE"
        if not copy.is_file() or copy.read_text(encoding="utf-8") != licence:
            errors.append(f"integrations/{folder}/LICENSE is missing or differs from the root LICENSE")
    for folder in PYTHON_PACKAGES:
        project = tomllib.loads((HERE / folder / "pyproject.toml").read_text(encoding="utf-8"))["project"]
        if project.get("license") != "Apache-2.0":
            errors.append(f"integrations/{folder}: licence is {project.get('license')!r}, expected Apache-2.0")
    checked = 0
    for dist in importlib.metadata.distributions():
        meta = dist.metadata
        name = meta.get("Name") or "?"
        text = (meta.get("License-Expression") or meta.get("License") or " ".join(meta.get_all("Classifier") or [])).strip()
        checked += 1
        if not text:
            errors.append(f"python {name}: no licence in its metadata")
        elif BANNED.search(text):
            errors.append(f"python {name}: disallowed licence {text[:80]!r}")
    entries = 0
    for folder in NPM_PACKAGES:
        package = json.loads((HERE / folder / "package.json").read_text(encoding="utf-8"))
        if package.get("license") != "Apache-2.0":
            errors.append(f"integrations/{folder}: licence is {package.get('license')!r}, expected Apache-2.0")
        lock = json.loads((HERE / folder / "package-lock.json").read_text(encoding="utf-8")).get("packages", {})
        for path, info in sorted(lock.items()):
            entries += 1
            value = info.get("license")
            if not isinstance(value, str) or not value.strip():
                errors.append(f"npm {folder} {path or '<root>'}: no licence")
            elif BANNED.search(value):
                errors.append(f"npm {folder} {path or '<root>'}: disallowed licence {value!r}")
    if errors:
        print("FAIL: integrations license-check:\n  " + "\n  ".join(errors), file=sys.stderr)
        return 1
    print(f"integrations license-check ok ({len(PYTHON_PACKAGES) + len(NPM_PACKAGES)} packages Apache-2.0; {checked} Python distributions, {entries} npm lock entries, 0 GPL/AGPL)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
