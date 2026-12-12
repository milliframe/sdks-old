# Milliframe SDKs. `make check` runs all verification gates.
.PHONY: python-test ts-test integrations-venv integrations-test integrations-lock license-check public-check readme-check root-check secrets check

PYTHON ?= python3
UV ?= uv
# The integrations' tests run in an environment of their own, built from hash-pinned requirements.
INTEGRATIONS_VENV := integrations/.venv
INTEGRATIONS_PYTHON := $(CURDIR)/$(INTEGRATIONS_VENV)/bin/python
INTEGRATIONS_PATH := $(CURDIR)/python/src:$(CURDIR)/integrations/guard/src:$(CURDIR)/integrations/mcp/src:$(CURDIR)/integrations/langchain/src:$(CURDIR)/integrations/llamaindex
AI_SDK_CORE := integrations/agent-frameworks/vercel-ai-sdk/node_modules/milliframe
# Any request that is not to this machine goes to a proxy that is not there: a test that reached a network would fail.
OFFLINE := HTTP_PROXY=http://127.0.0.1:9 HTTPS_PROXY=http://127.0.0.1:9 http_proxy=http://127.0.0.1:9 https_proxy=http://127.0.0.1:9 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost OPENAI_AGENTS_DISABLE_TRACING=1
GITLEAKS ?= $(firstword $(wildcard $(shell command -v gitleaks 2>/dev/null) $(HOME)/.local/bin/gitleaks /opt/homebrew/bin/gitleaks /usr/local/bin/gitleaks /usr/bin/gitleaks))
HOST_PLATFORM := $(shell uname -s | tr '[:lower:]' '[:upper:]')_$(shell uname -m | tr '[:lower:]' '[:upper:]')
GITLEAKS_VERSION := 8.30.1
GITLEAKS_SHA256_DARWIN_ARM64 := ba52fb1bfabbcde42f032afad3d6e0b19dff8ed105229a16e7caa338bbc0e84f
GITLEAKS_SHA256_TAR_DARWIN_ARM64 := b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5
GITLEAKS_SHA256_TAR_LINUX_X86_64 := 551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
GITLEAKS_SHA256_TAR_LINUX_AARCH64 := e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080
GITLEAKS_SHA256 ?= $(GITLEAKS_SHA256_$(HOST_PLATFORM))

python-test:
	cd python && PYTHONPATH=src $(PYTHON) -m unittest discover -s tests

ts-test:
	cd typescript && npm test

integrations-venv: $(INTEGRATIONS_VENV)/.installed

$(INTEGRATIONS_VENV)/.installed: integrations/requirements-test.txt
	@command -v $(UV) >/dev/null 2>&1 || { echo "integrations: uv is needed to build the test environment (https://docs.astral.sh/uv/)"; exit 1; }
	$(UV) venv -q --allow-existing --python 3.13 $(INTEGRATIONS_VENV)
	VIRTUAL_ENV=$(CURDIR)/$(INTEGRATIONS_VENV) $(UV) pip install -q --require-hashes -r integrations/requirements-test.txt
	@touch $@

integrations-test: integrations-venv
	@for package in guard mcp langchain llamaindex; do \
		echo "integrations/$$package"; \
		( cd integrations/$$package && $(OFFLINE) PYTHONPATH=$(INTEGRATIONS_PATH) $(INTEGRATIONS_PYTHON) -W error::ResourceWarning -m unittest discover -s tests ) || exit 1; \
	done
	cd integrations/agent-frameworks/vercel-ai-sdk && npm ci --no-audit --no-fund --silent
	@# The AI SDK package runs against this tree's milliframe, the release it goes out with, in place of the one npm installed.
	cd typescript && npm run --silent build
	rm -rf $(AI_SDK_CORE) && mkdir -p $(AI_SDK_CORE) && cp -R typescript/package.json typescript/dist $(AI_SDK_CORE)/
	cd integrations/agent-frameworks/vercel-ai-sdk && $(OFFLINE) MILLIFRAME_TEST_PYTHON=$(INTEGRATIONS_PYTHON) npm test

integrations-lock:
	cd integrations && $(UV) pip compile requirements-test.in --universal --generate-hashes --python-version 3.13 -o requirements-test.txt

license-check:
	@$(PYTHON) -c 'import importlib.metadata, json, re, sys, tomllib; \
	from pathlib import Path; \
	banned = re.compile(r"(?<![A-Za-z])A?GPL", re.I); \
	root_lic, py_lic, ts_lic = Path("LICENSE"), Path("python/LICENSE"), Path("typescript/LICENSE"); \
	errs = [f"missing {p}" for p in (root_lic, py_lic, ts_lic) if not p.is_file()]; \
	root_txt = root_lic.read_text(encoding="utf-8") if root_lic.is_file() else ""; \
	errs += ["root LICENSE is not Apache-2.0"] if root_txt and ("Apache License" not in root_txt or "Version 2.0" not in root_txt) else []; \
	errs += [f"{p} differs from root LICENSE" for p in (py_lic, ts_lic) if root_txt and p.is_file() and p.read_text(encoding="utf-8") != root_txt]; \
	py_proj = tomllib.loads(Path("python/pyproject.toml").read_text(encoding="utf-8")).get("project", {}); \
	py_pkg_lic = py_proj.get("license"); \
	errs += [f"python license is {py_pkg_lic!r}, expected Apache-2.0"] if py_pkg_lic != "Apache-2.0" else []; \
	dep_names = [re.split(r"[\s<>=!~;\[@]", d.strip(), maxsplit=1)[0] for d in py_proj.get("dependencies", []) if d.strip()]; \
	py_dep_lics = [(n, (m.get("License-Expression") or m.get("License") or " ".join(m.get_all("Classifier") or [])).strip()) for n in dep_names for m in (importlib.metadata.metadata(n),)]; \
	errs += [f"python dep {n}: missing license" for n, lic in py_dep_lics if not lic]; \
	errs += [f"python dep {n}: disallowed license {lic!r}" for n, lic in py_dep_lics if banned.search(lic)]; \
	ts_pkg_lic = json.loads(Path("typescript/package.json").read_text(encoding="utf-8")).get("license"); \
	errs += [f"typescript license is {ts_pkg_lic!r}, expected Apache-2.0"] if ts_pkg_lic != "Apache-2.0" else []; \
	pkgs = json.loads(Path("typescript/package-lock.json").read_text(encoding="utf-8")).get("packages", {}); \
	errs += ["typescript/package-lock.json has no packages"] if not pkgs else []; \
	root_lbl, lic_key = "<root>", "license"; \
	errs += [f"typescript lock {p or root_lbl}: missing license" for p, info in sorted(pkgs.items()) if not isinstance(info.get(lic_key), str) or not info[lic_key].strip()]; \
	errs += [f"typescript lock {p or root_lbl}: disallowed license {info[lic_key]!r}" for p, info in sorted(pkgs.items()) if isinstance(info.get(lic_key), str) and banned.search(info[lic_key])]; \
	print("FAIL: license-check:\n  " + "\n  ".join(errs), file=sys.stderr) if errs else print(f"license-check ok (Apache-2.0 parity; {len(dep_names)} Python deps, {len(pkgs)} npm lock entries, 0 GPL/AGPL)"); \
	sys.exit(1 if errs else 0)'
	@$(MAKE) --no-print-directory integrations-venv
	@$(INTEGRATIONS_PYTHON) integrations/license_check.py

public-check:
	@test -f LICENSE || { echo "FAIL: missing root LICENSE"; exit 1; }
	@test ! -f AGENTS.md || { echo "FAIL: public repository must not contain AGENTS.md"; exit 1; }
	@$(PYTHON) -c 'import sys; from pathlib import Path; \
	skip = {"node_modules", ".venv", "dist"}; \
	targets = [Path("README.md"), Path("python/README.md"), Path("typescript/README.md")] + sorted(p for p in Path("integrations").rglob("*.md") if not skip & set(p.parts)); \
	hits = [f"{p}:{i}: {line.strip()}" for p in targets for i, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1) if "../" in line]; \
	print("FAIL: relative ../ reference in public README:\n  " + "\n  ".join(hits), file=sys.stderr) if hits else print(f"public README check ok ({len(targets)} READMEs, zero ../ refs)"); \
	sys.exit(1 if hits else 0)'

readme-check:
	@lines=$$(wc -l < README.md | tr -d ' '); \
	if [ "$$lines" -gt 200 ]; then echo "README.md has $$lines lines (cap 200)"; exit 1; fi; \
	echo "README.md: $$lines lines (cap 200)"

root-check:
	@stray=$$(find . -maxdepth 1 -name '*.md' ! -name 'README.md' | sort); \
	if [ -n "$$stray" ]; then echo "stray root markdown files: $$stray"; exit 1; fi; \
	echo "root markdown ok"

secrets:
	@found=$$(if [ -n "$(GITLEAKS)" ]; then "$(GITLEAKS)" version 2>/dev/null || true; fi); \
	if [ "$$found" != "$(GITLEAKS_VERSION)" ]; then echo "secrets: gitleaks $(GITLEAKS_VERSION) is needed, found $${found:-none}"; exit 1; fi
	@if [ -n "$(GITLEAKS_SHA256)" ]; then \
		if command -v sha256sum >/dev/null 2>&1; then got=$$(sha256sum "$(GITLEAKS)" | awk '{print $$1}'); \
		else got=$$(shasum -a 256 "$(GITLEAKS)" | awk '{print $$1}'); fi; \
		if [ "$$got" != "$(GITLEAKS_SHA256)" ]; then echo "gitleaks: SHA-256 mismatch on $(HOST_PLATFORM) (expected $(GITLEAKS_SHA256), got $${got:-none})"; exit 1; fi; \
	fi
	"$(GITLEAKS)" git --log-opts=HEAD --redact --no-banner --exit-code 1 .
	@set -e; tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	cp "$$(git rev-parse --git-path index)" "$$tmp/index"; \
	GIT_INDEX_FILE="$$tmp/index" git add -A; \
	tree=$$(GIT_INDEX_FILE="$$tmp/index" git write-tree); \
	mkdir "$$tmp/files"; git archive "$$tree" | tar -x -C "$$tmp/files"; \
	"$(GITLEAKS)" dir "$$tmp/files" --redact --no-banner --exit-code 1

check: python-test ts-test integrations-test license-check public-check readme-check root-check secrets
