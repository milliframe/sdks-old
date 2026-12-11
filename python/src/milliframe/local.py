"""Pluggable local runtime backends for offline Nano and CLI execution."""

from __future__ import annotations

import importlib
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from .errors import LocalRuntimeError
from .types import InferenceEvent, Status
from .verification import sha256_file


class LocalNanoBackend:
    """Abstract interface for local in-process or CLI-backed Milliframe runtimes."""

    def status(self) -> Status:
        """Report local backend readiness."""
        return Status(
            status="ok",
            message="Local runtime backend configured.",
            delivery_mode="local_nano",
            raw={"status": "ok", "delivery_mode": "local_nano"},
        )

    def analyze(
        self,
        *,
        data: bytes | None,
        file_path: Path | None,
        models: list[str],
        model_versions: dict[str, str] | None,
        model_options: dict[str, Any] | None,
        mode: str,
        output: str,
        output_dir: Path | None,
        session_id: str | None,
    ) -> InferenceEvent:
        raise NotImplementedError("Subclasses of LocalNanoBackend must implement analyze().")

    def analyze_payload(
        self,
        *,
        data: bytes | None,
        file_path: Path | None,
        models: list[str],
        model_versions: dict[str, str] | None,
        model_options: dict[str, Any] | None,
        mode: str,
        session_id: str | None,
    ) -> tuple[dict[str, Any], tuple[str, bytes] | None]:
        """Run as :meth:`analyze` does, and hand back what a pack handed on in place of the input as well.

        Returns the event as the runtime wrote it and the payload as ``(file name, bytes)``, or ``None`` where the run
        handed nothing on. The client holds both to the event's custody record before returning them
        (``Client.analyze(..., payload=True)``). A backend that runs nothing able to hand a payload back says so.
        """
        raise LocalRuntimeError(
            f"{type(self).__name__} hands no payload back. payload=True runs on a self-hosted server "
            "(Client.from_local_server(...)) or with the Milliframe CLI (SubprocessMfBackend)."
        )


class SubprocessMfBackend(LocalNanoBackend):
    """Local backend delegating offline analysis to the ``mf`` CLI binary."""

    def __init__(
        self,
        *,
        packs: Sequence[str | Path] = (),
        mf_bin: str = "mf",
        license_path: str | Path | None = None,
        timeout: float = 300.0,
    ) -> None:
        self.packs = [Path(p) for p in packs]
        self.mf_bin = mf_bin
        self.license_path = Path(license_path) if license_path is not None else None
        self.timeout = timeout

    def _resolve_binary(self) -> str:
        candidate = Path(self.mf_bin)
        if candidate.is_file():
            return str(candidate)
        found = shutil.which(self.mf_bin)
        if found:
            return found
        raise LocalRuntimeError(
            f"Local CLI binary {self.mf_bin!r} was not found on PATH. "
            "Install the Milliframe CLI or switch to a self-hosted server via Client.from_local_server(...)."
        )

    def status(self) -> Status:
        try:
            binary = self._resolve_binary()
        except LocalRuntimeError as err:
            return Status(
                status="unavailable",
                message=str(err),
                delivery_mode="local_nano",
                raw={"status": "unavailable", "message": str(err), "delivery_mode": "local_nano"},
            )
        return Status(
            status="ok",
            message=f"Local CLI ready ({binary}, {len(self.packs)} pack(s) configured).",
            delivery_mode="local_nano",
            raw={"status": "ok", "binary": binary, "packs": [str(p) for p in self.packs]},
        )

    def analyze(
        self,
        *,
        data: bytes | None,
        file_path: Path | None,
        models: list[str],
        model_versions: dict[str, str] | None,
        model_options: dict[str, Any] | None,
        mode: str,
        output: str,
        output_dir: Path | None,
        session_id: str | None,
    ) -> InferenceEvent:
        del model_versions, session_id
        return InferenceEvent.from_dict(
            self._run(
                data=data,
                file_path=file_path,
                models=models,
                model_options=model_options,
                mode=mode,
                output=output,
                output_dir=output_dir,
            )
        )

    def analyze_payload(
        self,
        *,
        data: bytes | None,
        file_path: Path | None,
        models: list[str],
        model_versions: dict[str, str] | None,
        model_options: dict[str, Any] | None,
        mode: str,
        session_id: str | None,
    ) -> tuple[dict[str, Any], tuple[str, bytes] | None]:
        """``mf analyze`` with a fresh ``--out-dir``: the CLI writes a document pack's payload there, and nothing else."""
        del model_versions, session_id
        with tempfile.TemporaryDirectory(prefix="milliframe_payload_") as folder:
            out_dir = Path(folder)
            event = self._run(
                data=data,
                file_path=file_path,
                models=models,
                model_options=model_options,
                mode=mode,
                output="both",
                output_dir=out_dir,
            )
            written = sorted(path for path in out_dir.iterdir())
            if len(written) > 1:
                raise LocalRuntimeError(
                    f"The local CLI wrote {len(written)} files ({', '.join(path.name for path in written)}); a run hands on one payload."
                )
            if not written or not written[0].is_file():
                return event, None
            return event, (written[0].name, written[0].read_bytes())

    def _run(
        self,
        *,
        data: bytes | None,
        file_path: Path | None,
        models: list[str],
        model_options: dict[str, Any] | None,
        mode: str,
        output: str,
        output_dir: Path | None,
    ) -> dict[str, Any]:
        """Run ``mf analyze`` once and return the event it printed, as it printed it."""
        binary = self._resolve_binary()
        if not self.packs:
            raise LocalRuntimeError(
                "SubprocessMfBackend requires at least one verified pack path via packs=[...]."
            )

        temp_file: Path | None = None
        try:
            if file_path is not None:
                target_path = file_path
            elif data is not None:
                with tempfile.NamedTemporaryFile(prefix="milliframe_", delete=False) as handle:
                    handle.write(data)
                    temp_file = Path(handle.name)
                target_path = temp_file
            else:
                raise LocalRuntimeError("Either a local file path or raw bytes must be provided.")

            cmd: list[str] = [binary, "analyze"]
            for pack in self.packs:
                cmd.extend(["--pack", str(pack)])
            if self.license_path is not None:
                cmd.extend(["--license", str(self.license_path)])
            if models:
                cmd.extend(["--models", ",".join(models)])
            if mode:
                cmd.extend(["--mode", mode])
            if model_options:
                cmd.extend(["--model-options", json.dumps(model_options, sort_keys=True, separators=(",", ":"))])
            if output_dir is not None:
                cmd.extend(["--out-dir", str(output_dir), "--output", output])
            cmd.append(str(target_path))

            timed_out = False
            try:
                completed = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=self.timeout,
                    check=False,
                )
            except OSError as err:
                raise LocalRuntimeError(f"Failed to launch {binary!r}: {err}") from err
            except subprocess.TimeoutExpired:
                timed_out = True
            if timed_out:
                # Raised outside the handler, so the error neither chains nor keeps the expired command line, which holds
                # the options, doc-redact's terms among them.
                raise LocalRuntimeError(f"Local CLI timed out after {self.timeout}s.")

            if completed.returncode != 0:
                stderr = completed.stderr.strip() or f"exit status {completed.returncode}"
                raise LocalRuntimeError(f"Local CLI refused analysis: {stderr}")

            lines = [line.strip() for line in completed.stdout.splitlines() if line.strip()]
            if not lines:
                raise LocalRuntimeError("Local CLI exited cleanly but emitted no JSON event.")
            try:
                payload = json.loads(lines[0])
            except ValueError as err:
                raise LocalRuntimeError("Local CLI emitted invalid JSON on stdout.") from err
            if not isinstance(payload, dict):
                raise LocalRuntimeError("Local CLI emitted a non-object JSON payload.")
            return payload
        finally:
            if temp_file is not None:
                try:
                    temp_file.unlink()
                except OSError:
                    pass


class OnnxNanoBackend(LocalNanoBackend):
    """Optional local Nano provider seam powered by ``milliframe[local]``.

    Core ``milliframe`` keeps zero runtime dependencies. Install optional local
    extras (``pip install "milliframe[local]"``) and supply verified model
    weights (or a custom runner) to run local Nano inference in-process.
    """

    REQUIRED_EXTRAS = ("onnxruntime", "numpy", "PIL")

    def __init__(
        self,
        *,
        model_paths: Mapping[str, str | Path] | None = None,
        expected_sha256: Mapping[str, str] | None = None,
        runner: Callable[..., InferenceEvent | Mapping[str, Any]] | None = None,
        providers: Sequence[str] = ("CPUExecutionProvider",),
        _importer: Callable[[str], Any] = importlib.import_module,
    ) -> None:
        self.model_paths = {k: Path(v) for k, v in (model_paths or {}).items()}
        self.expected_sha256 = dict(expected_sha256 or {})
        self.runner = runner
        self.providers = tuple(providers)
        self._importer = _importer

    def _missing_extras(self) -> list[str]:
        missing: list[str] = []
        for module_name in self.REQUIRED_EXTRAS:
            try:
                self._importer(module_name)
            except ImportError:
                missing.append(module_name)
        return missing

    def _weight_problems(self) -> list[str]:
        """What :meth:`analyze` would refuse in the configured weights: a file that is not there, or
        whose SHA-256 is not the one given in ``expected_sha256`` (read once a call, when one is given)."""
        problems: list[str] = []
        for model_id, weight_path in sorted(self.model_paths.items()):
            if not weight_path.is_file():
                problems.append(f"{model_id}: {weight_path} does not exist")
                continue
            expected = self.expected_sha256.get(model_id)
            if expected is not None and sha256_file(weight_path) != expected:
                problems.append(f"{model_id}: {weight_path} is not the file expected_sha256 names")
        return problems

    def status(self) -> Status:
        """Ready only when :meth:`analyze` could run: the extras import, every configured weight
        file exists (and matches ``expected_sha256`` where one is given), and a runner is attached."""
        missing = self._missing_extras()
        if missing:
            msg = (
                f"Optional local Nano dependencies missing ({', '.join(missing)}). "
                'Install them with: pip install "milliframe[local]"'
            )
            return Status(
                status="unavailable",
                message=msg,
                delivery_mode="local_nano",
                raw={"status": "unavailable", "missing_extras": missing, "delivery_mode": "local_nano"},
            )
        if not self.model_paths and self.runner is None:
            msg = "Local Nano extras are installed, but no local model weight paths are configured yet."
            return Status(
                status="unavailable",
                message=msg,
                delivery_mode="local_nano",
                raw={"status": "unavailable", "configured_models": [], "delivery_mode": "local_nano"},
            )
        problems = self._weight_problems()
        if problems:
            return Status(
                status="unavailable",
                message="Local Nano weights are not usable: " + "; ".join(problems) + ".",
                delivery_mode="local_nano",
                raw={
                    "status": "unavailable",
                    "weight_problems": problems,
                    "configured_models": sorted(self.model_paths),
                    "delivery_mode": "local_nano",
                },
            )
        if self.runner is None:
            return Status(
                status="unavailable",
                message=(
                    "Local Nano weights are in place, but no runner is attached to execute them: pass runner=..., "
                    "use SubprocessMfBackend with the Milliframe CLI, or connect to a self-hosted server via "
                    "Client.from_local_server(...)."
                ),
                delivery_mode="local_nano",
                raw={
                    "status": "unavailable",
                    "runner": None,
                    "configured_models": sorted(self.model_paths),
                    "delivery_mode": "local_nano",
                },
            )
        return Status(
            status="ok",
            message=f"Local Nano runtime ready ({len(self.model_paths)} configured model(s)).",
            delivery_mode="local_nano",
            raw={
                "status": "ok",
                "providers": list(self.providers),
                "configured_models": sorted(self.model_paths),
                "delivery_mode": "local_nano",
            },
        )

    def analyze(
        self,
        *,
        data: bytes | None,
        file_path: Path | None,
        models: list[str],
        model_versions: dict[str, str] | None,
        model_options: dict[str, Any] | None,
        mode: str,
        output: str,
        output_dir: Path | None,
        session_id: str | None,
    ) -> InferenceEvent:
        missing = self._missing_extras()
        if missing:
            raise LocalRuntimeError(
                f"Local Nano inference requires optional packages ({', '.join(missing)}) that are not installed. "
                'Install them with `pip install "milliframe[local]"`, or connect to a self-hosted container with '
                "`Client.from_local_server(...)`."
            )

        for model_id in models:
            weight_path = self.model_paths.get(model_id)
            if weight_path is None:
                if self.runner is None:
                    raise LocalRuntimeError(
                        f"No local Nano weights are configured for model {model_id!r}. "
                        "Pass model_paths={...} pointing to verified Nano weights, or use Client(runtime='cloud') "
                        "or Client.from_local_server(...)."
                    )
                continue
            if not weight_path.is_file():
                raise LocalRuntimeError(f"Configured weights for {model_id!r} do not exist: {weight_path}")
            expected = self.expected_sha256.get(model_id)
            if expected is not None:
                actual = sha256_file(weight_path)
                if actual != expected:
                    raise LocalRuntimeError(
                        f"SHA-256 mismatch for local weights of {model_id!r}: expected {expected}, got {actual}."
                    )

        if self.runner is None:
            raise LocalRuntimeError(
                "In-process Nano weights are verified, but no model execution runner is attached yet. "
                "Provide a custom runner=... callback, use SubprocessMfBackend with the Milliframe CLI, "
                "or connect to a self-hosted server via Client.from_local_server(...)."
            )

        result = self.runner(
            data=data,
            file_path=file_path,
            models=models,
            model_versions=model_versions,
            model_options=model_options,
            mode=mode,
            output=output,
            output_dir=output_dir,
            session_id=session_id,
            providers=self.providers,
            model_paths=dict(self.model_paths),
        )
        if isinstance(result, InferenceEvent):
            return result
        if isinstance(result, Mapping):
            return InferenceEvent.from_dict(result)
        raise LocalRuntimeError("Local Nano runner returned an invalid result object.")
