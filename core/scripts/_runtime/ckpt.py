"""Atomic, verified JSON checkpoints and a loud finished-output guard for long jobs.

Checkpoint file layout (one JSON document, one atomic write, no sidecar):

    {"payload": {"schema": 1, "config_hash": "<sha256>", "state": {...}},
     "payload_sha256": "<sha256 of canonical payload>"}

A load succeeds only if all of these hold:

  * the file parses as JSON (a truncated file fails here);
  * the embedded payload hash matches the payload (an edited file fails here);
  * the stored config hash equals the hash of the config the caller passes in (a mismatched
    config is REFUSED with ConfigMismatchError, never silently discarded or reused).

Nothing is ever resumed from a file that fails a check. The caller decides what to do with the
error; the usual choice is to stop and let a human move the file aside.

Why no sidecar: an earlier layout wrote the checkpoint and a `<checkpoint>.sha256` sidecar as two
atomic writes, so a kill between them left a pair that loaded as corrupt with no recovery. The
embedded payload hash already catches every edit or truncation that the sidecar caught, so the
sidecar added a failure mode and no protection. One file, one atomic write: a kill leaves the old
checkpoint or the new one, and both verify.

Writes go to a temp file in the same directory, are fsynced, then renamed over the target with
os.replace, and the directory is fsynced where the platform allows it.

Finished outputs: `check_output` returns False when no output exists, True when an existing output
was written for the same config (an idempotent re-run can stop there), and raises when the file
exists for a different config or cannot be parsed. `write_output_once` refuses to replace an
existing file at all.

`GracefulStop` installs SIGINT/SIGTERM handlers that run a save callback and then exit with
128 + signal number. A second signal exits immediately.
"""
from __future__ import annotations

import hashlib
import json
import os
import signal
from pathlib import Path
from typing import Any, Callable, Mapping, Optional

SCHEMA = 1
CONFIG_HASH_KEY = "config_hash"


class CheckpointError(RuntimeError):
    """Base class for every checkpoint and output-guard failure."""


class CorruptCheckpointError(CheckpointError):
    """The checkpoint fails its embedded payload hash, has an unknown schema, or is not valid JSON."""


class ConfigMismatchError(CheckpointError):
    """The checkpoint was written under a different configuration."""


class OutputExistsError(CheckpointError):
    """A finished output already exists and must not be overwritten by this run."""


def _json_default(obj: Any) -> Any:
    if hasattr(obj, "tolist"):
        return obj.tolist()
    return str(obj)


def canonical_json(obj: Any) -> str:
    """Deterministic JSON text: sorted keys, no whitespace. Used for every hash in this module."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=_json_default)


def canonical_hash(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def _fsync_dir(directory: Path) -> None:
    try:
        fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return  # not supported on this platform; the file fsync above still holds
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def atomic_write_bytes(path: Path, data: bytes) -> None:
    """Write `data` to `path` so that readers see either the old bytes or the new bytes."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise
    _fsync_dir(path.parent)


def save_checkpoint(path: Path, config_key: Mapping[str, Any], state: Mapping[str, Any]) -> None:
    """Atomically save `state` (a JSON-serialisable mapping with string keys) under `config_key`.

    One atomic write. A failure at any point leaves the previous checkpoint, or the new one, intact."""
    path = Path(path)
    payload = {"schema": SCHEMA, CONFIG_HASH_KEY: canonical_hash(dict(config_key)),
               "state": dict(state)}
    data = canonical_json({"payload": payload, "payload_sha256": canonical_hash(payload)}).encode("utf-8")
    atomic_write_bytes(path, data)


def load_checkpoint(path: Path, config_key: Mapping[str, Any]) -> Optional[dict]:
    """Return the saved state, None if there is no checkpoint, or raise. Never returns partial data."""
    path = Path(path)
    if not path.exists():
        return None
    data = path.read_bytes()
    try:
        body = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise CorruptCheckpointError(f"{path}: not valid JSON ({exc})") from exc
    payload = body.get("payload") if isinstance(body, dict) else None
    if not isinstance(payload, dict) or canonical_hash(payload) != body.get("payload_sha256"):
        raise CorruptCheckpointError(f"{path}: payload hash does not verify")
    if payload.get("schema") != SCHEMA:
        raise CorruptCheckpointError(f"{path}: unknown checkpoint schema {payload.get('schema')!r}")
    expected = canonical_hash(dict(config_key))
    if payload.get(CONFIG_HASH_KEY) != expected:
        raise ConfigMismatchError(
            f"{path}: written under a different config (stored {str(payload.get(CONFIG_HASH_KEY))[:12]}, "
            f"current {expected[:12]}). Move the checkpoint aside to start fresh; not resuming.")
    return payload["state"]


def check_output(out_path: Path, config_key: Mapping[str, Any]) -> bool:
    """False if `out_path` is absent. True if it exists and was written for this config.

    Raises OutputExistsError if it exists for another config or cannot be parsed. The output must
    carry a top-level `config_hash` (see `write_output_once`)."""
    out_path = Path(out_path)
    if not out_path.exists():
        return False
    try:
        blob = json.loads(out_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise OutputExistsError(f"{out_path} exists but is not readable JSON; refusing to overwrite") from exc
    if isinstance(blob, dict) and blob.get(CONFIG_HASH_KEY) == canonical_hash(dict(config_key)):
        return True
    raise OutputExistsError(f"{out_path} exists for a different config; refusing to overwrite. "
                            "Move it aside deliberately if a re-run is intended.")


def write_output_once(out_path: Path, config_key: Mapping[str, Any], blob: Mapping[str, Any]) -> None:
    """Atomically write a finished output. Refuses if anything already exists at `out_path`."""
    out_path = Path(out_path)
    if out_path.exists():
        raise OutputExistsError(f"{out_path} already exists; refusing to overwrite a finished output")
    record = dict(blob)
    record[CONFIG_HASH_KEY] = canonical_hash(dict(config_key))
    atomic_write_bytes(out_path, (json.dumps(record, indent=2, default=_json_default) + "\n").encode("utf-8"))


class GracefulStop:
    """Context manager: on SIGINT or SIGTERM run `save()` (if given), then exit with 128 + signum.

    A second signal while the first is being handled exits at once without saving. Handlers are
    restored on exit. Install only from the main thread (Python restriction on signal.signal)."""

    def __init__(self, save: Optional[Callable[[], None]] = None,
                 on_signal: Optional[Callable[[int], None]] = None) -> None:
        self._save = save
        self._on_signal = on_signal
        self._previous: dict[int, Any] = {}
        self._received: Optional[int] = None

    def __enter__(self) -> "GracefulStop":
        for signum in (signal.SIGINT, signal.SIGTERM):
            self._previous[signum] = signal.signal(signum, self._handle)
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        for signum, previous in self._previous.items():
            signal.signal(signum, previous)
        self._previous.clear()
        return False

    def _handle(self, signum: int, frame) -> None:
        if self._received is not None:
            os._exit(128 + signum)
        self._received = signum
        if self._on_signal is not None:
            self._on_signal(signum)
        if self._save is not None:
            try:
                self._save()
            except Exception as exc:  # the save failed; say so, then still exit
                print(f"GracefulStop: save failed during signal {signum}: {exc}", flush=True)
        raise SystemExit(128 + signum)
