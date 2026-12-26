"""Structured run logger for long pipeline scripts: JSONL file plus human console lines.

One RunLog per process run. It writes one JSON object per line to `<log_dir>/<run_id>.jsonl` and
prints a short human line for each event. Events:

  run_start            run id, script name, redacted argv, git sha (best effort), config hash,
                       python / numpy / torch versions, log path
  unit_start/unit_end  one "unit" of work (a seed, a cell, an arm); unit_end carries duration_s,
                       units_done, units_total and eta_s (mean unit duration x units left)
  heartbeat            every `heartbeat_s` seconds while running: elapsed, units done, ETA, units
                       currently in flight (so a silent multi-hour job still shows it is alive)
  interrupted          KeyboardInterrupt / SystemExit that unwound the run
  uncaught_exception   any other exception that escaped the `with` block, with its full traceback
  run_end              final status and totals

Secrets: keys whose names look like credentials are replaced with a redaction marker in every logged
mapping and in argv. A name is a credential when its last word is `token`, `tokens`, `pass`, `bearer` or `cookie`
(HF_TOKEN, GH_TOKEN, myToken, --hf-token, db_pass), when it contains secret, password, api key, private
key, access key or credential, or when it has an `auth` / `authorization` word. A short
allow-list of count and config names is exempt (d_token, n_tokens, max_tokens, token_count, tokenizer_name,
author, oauth; see is_secret_name). Every string that is logged, including exception messages, tracebacks,
console lines and free-form event fields, is also scrubbed for URL credentials (`scheme://user:pass@host`),
`key=value` / `key: value` pairs whose key is a credential name (also JSON-quoted and quoted values with
spaces), `Authorization` / `Proxy-Authorization` / `Cookie` headers (the whole value to the end of the line,
whatever the scheme: Bearer, Basic, Token, ApiKey ...), `ApiKey <value>` pairs and bearer tokens. argv
additionally masks `-p VALUE` / `-pVALUE` password flags. Scrubbing is pattern-based: a secret in a form
none of these patterns matches is not caught. Every pattern is linear in the length of the text (no
quadratic backtracking), because scrub_text also runs on exception text in the failure handler.

config_hash is a keyed digest of the UNREDACTED config, so changing a masked value still changes
the hash, and the hash does not reveal it. Its key is a fixed domain separator, not a secret: it
stops the digest being confused with other hashes, but it does not stop an offline guess of a
low-entropy secret value when the other, non-secret, config fields are known.

Git: `git rev-parse HEAD` and `git status --porcelain` only, with `--no-optional-locks`, so nothing
in the repository is written. Any failure (not a repo, git missing) logs null.

Usage:
    from _runtime.runlog import RunLog
    with RunLog("54b_unsw_surrogate_shap", config.LOGS, cfg, total_units=5) as log:
        log.unit_start("seed=42")
        ...
        log.unit_end("seed=42", status="done")
"""
from __future__ import annotations

import hashlib
import hmac
import importlib.metadata
import json
import os
import platform
import re
import subprocess
import sys
import threading
import time
import traceback
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence, TextIO

from _runtime.ckpt import canonical_json

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_HEARTBEAT_S = 60.0
REDACTED = "***REDACTED***"
# Names that are credentials wherever they appear in a key (unambiguous as substrings).
_STRONG_NAME_RE = re.compile(r"secret|passw|pwd|credential|private[_.\s-]?key|access[_.\s-]?key|api[_.\s-]?key",
                             re.IGNORECASE)
# A whole word that is a credential on its own, in any position.
_AUTH_WORDS = frozenset({"auth", "authorization", "authz"})
# A name whose LAST word is one of these is a credential (HF_TOKEN, GH_TOKEN, myToken, db_pass, bearer),
# unless the word before it marks a count or a config width (d_token, n_tokens, max_tokens).
_LAST_SECRET_WORDS = frozenset({"token", "tokens", "pass", "bearer", "cookie", "cookies"})
_NOT_SECRET_QUALIFIERS = frozenset({
    "d", "n", "num", "max", "min", "total", "count", "avg", "mean", "vocab", "prompt", "completion",
    "input", "output", "new", "pad", "mask", "cls", "sep", "bos", "eos", "unk", "special", "seq",
    "batch", "per", "top", "dim", "len"})
_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def is_secret_name(name: str) -> bool:
    """True if a config key or flag name looks like a credential. Strong words (secret, passw*, api key ...)
    match as substrings; `auth`, `authorization` match as whole words; `token`, `tokens`, `pass`,
    `bearer` and `cookie` match when they are the last word (HF_TOKEN, myToken, --hf-token yes) unless the word before
    them is a count or width marker (d_token, n_tokens, max_tokens no). tokenizer_name, token_count,
    author, oauth, keyboard, bypass are not credentials."""
    norm = _CAMEL_RE.sub("_", str(name).strip().strip("'\"")).lower()
    if _STRONG_NAME_RE.search(norm):
        return True
    words = [w for w in re.split(r"[^a-z0-9]+", norm) if w]
    if any(w in _AUTH_WORDS for w in words):
        return True
    if not words or words[-1] not in _LAST_SECRET_WORDS:
        return False
    return len(words) == 1 or words[-2] not in _NOT_SECRET_QUALIFIERS


class _SecretKeyMatcher:
    """Keeps the old `SECRET_KEY_RE.search(name)` call shape on top of is_secret_name."""

    @staticmethod
    def search(name: str):
        return True if is_secret_name(name) else None


SECRET_KEY_RE = _SecretKeyMatcher()
# scheme://user:password@host -> the password (and user) are masked, the host is kept. The left boundary
# makes a match start only at the start of a scheme-like run, and the user part cannot contain a colon, so
# the scan is linear (a long run of colons or `a-a-a-` no longer rescans the rest of the string per start).
URL_CREDENTIALS_RE = re.compile(
    r"(?<![A-Za-z0-9+.-])([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s@:]*:[^/\s@]*@")
# key=value / key: value / "key": "value" anywhere in a string. The value is a quoted string (spaces
# allowed), or an optional auth scheme (Bearer, Basic) followed by one token. Whether the key is a
# credential is decided by is_secret_name in scrub_text. The lookbehind makes a match start only at the
# start of a word / dash / dot run, so a long run is scanned once, not once per position (linear).
KEY_VALUE_TEXT_RE = re.compile(
    r"""(?<![\w.-])(?P<key>["']?[\w.-]+["']?)(?P<sep>\s*[=:]\s*)"""
    r"""(?P<val>"[^"]*"|'[^']*'|(?:(?:bearer|basic|digest)\s+)?[^\s"',}\]]+)""",
    re.IGNORECASE)
# The value of these header-like keys runs to the end of the line (or a closing quote or bracket), whatever
# its scheme and however many words it has: `Authorization: Token abc def`, `Cookie: a=1; b=2`.
_WIDE_VALUE_WORDS = frozenset({"authorization", "authz", "cookie", "cookies"})
WIDE_VALUE_RE = re.compile(r"""[^\r\n"'}\]]+""")
# `ApiKey abc def` (no separator): the whole rest of the line is the value.
API_KEY_SCHEME_RE = re.compile(r"(?i)(?<![\w.-])(api[-_]?key[ \t]+)(?![ \t=:\"'])[^\r\n\"'}\]]+")
BEARER_RE = re.compile(r"(?i)(\bbearer\s+)(?!\*\*\*REDACTED)[^\s\"',}\]]+")
SECRET_SHORT_FLAGS = frozenset({"-p", "-P"})  # password flags (mysql -p, sshpass -p style)
CONFIG_HASH_DOMAIN = b"runlog.config_hash.v1"  # domain separator for config_hash, not a secret
GIT_TIMEOUT_S = 5.0


def _key_words(key: str) -> list[str]:
    norm = _CAMEL_RE.sub("_", key.strip().strip("'\"")).lower()
    return [w for w in re.split(r"[^a-z0-9]+", norm) if w]


def _mask_key_values(text: str) -> str:
    """Mask the value of every credential-named `key=value` / `key: value` pair, left to right. Header-like
    keys (Authorization, Cookie) swallow the rest of the line."""
    out: list[str] = []
    pos = 0
    while True:
        m = KEY_VALUE_TEXT_RE.search(text, pos)
        if m is None:
            break
        key = m.group("key")
        if not is_secret_name(key):
            out.append(text[pos:m.end()])
            pos = m.end()
            continue
        end = m.end()
        val = m.group("val")
        if val[:1] not in "\"'" and _WIDE_VALUE_WORDS.intersection(_key_words(key)):
            wide = WIDE_VALUE_RE.match(text, m.start("val"))
            end = wide.end() if wide else end
        out.append(text[pos:m.start("val")] + REDACTED)
        pos = end
    out.append(text[pos:])
    return "".join(out)


def scrub_text(text: str) -> str:
    """Mask credentials inside free text: URL user:password, credential-named key=value pairs, header values,
    bearer tokens. Linear in len(text)."""
    text = URL_CREDENTIALS_RE.sub(lambda m: f"{m.group(1)}{REDACTED}@", text)
    text = _mask_key_values(text)
    text = API_KEY_SCHEME_RE.sub(lambda m: m.group(1) + REDACTED, text)
    return BEARER_RE.sub(lambda m: m.group(1) + REDACTED, text)


def redact(obj: Any) -> Any:
    """Return a copy of `obj` safe to log: credential-looking keys masked, strings scrubbed, values JSON-friendly."""
    if isinstance(obj, Mapping):
        return {str(k): (REDACTED if is_secret_name(str(k)) else redact(v))
                for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [redact(v) for v in obj]
    if isinstance(obj, str):
        return scrub_text(obj)
    if obj is None or isinstance(obj, (bool, int, float)):
        return obj
    if hasattr(obj, "tolist"):
        return redact(obj.tolist())
    return scrub_text(str(obj))


def redact_argv(argv: Sequence[str]) -> list[str]:
    """Mask credential values in argv: `--name VALUE`, `-p VALUE`, `-pVALUE`, `--name=VALUE`, `name=VALUE`."""
    out: list[str] = []
    mask_next = False
    for arg in argv:
        text = str(arg)
        if mask_next:
            out.append(REDACTED)
            mask_next = False
            continue
        if text in SECRET_SHORT_FLAGS or (text.startswith("--") and "=" not in text
                                          and is_secret_name(text)):
            out.append(text)
            mask_next = True
            continue
        if len(text) > 2 and text[:2] in SECRET_SHORT_FLAGS:
            out.append(text[:2] + REDACTED)
            continue
        out.append(scrub_text(text))
    return out


def config_hash(config: Mapping[str, Any] | None) -> str:
    """Keyed digest (HMAC-SHA256) of the UNREDACTED config. Any change to any setting, secret or not,
    changes the hash; the hash does not contain the values. See the module docstring for the limit."""
    payload = canonical_json(dict(config or {})).encode("utf-8")
    return hmac.new(CONFIG_HASH_DOMAIN, payload, hashlib.sha256).hexdigest()


def git_provenance(repo_dir: Path = REPO_ROOT) -> dict[str, Any]:
    """Best-effort commit sha and dirty flag. Read-only git calls; every failure returns None."""
    result: dict[str, Any] = {"git_sha": None, "git_dirty": None}
    try:
        sha = subprocess.run(["git", "-C", str(repo_dir), "rev-parse", "HEAD"], capture_output=True,
                             text=True, timeout=GIT_TIMEOUT_S, check=False)
        if sha.returncode == 0:
            result["git_sha"] = sha.stdout.strip() or None
        status = subprocess.run(["git", "--no-optional-locks", "-C", str(repo_dir), "status",
                                 "--porcelain"], capture_output=True, text=True,
                                timeout=GIT_TIMEOUT_S, check=False)
        if status.returncode == 0:
            result["git_dirty"] = bool(status.stdout.strip())
    except (OSError, subprocess.SubprocessError):
        pass
    return result


def library_versions() -> dict[str, Any]:
    """Versions from package metadata (no imports, so torch stays optional and cheap)."""
    out: dict[str, Any] = {"python": platform.python_version()}
    for pkg in ("numpy", "torch"):
        try:
            out[pkg] = importlib.metadata.version(pkg)
        except importlib.metadata.PackageNotFoundError:
            out[pkg] = None
    return out


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class RunLog:
    """Context manager that owns one JSONL log file and the console output for one run."""

    def __init__(self, name: str, log_dir: Path, config: Optional[Mapping[str, Any]] = None, *,
                 total_units: Optional[int] = None, heartbeat_s: float = DEFAULT_HEARTBEAT_S,
                 console: Optional[TextIO] = None, repo_dir: Path = REPO_ROOT,
                 argv: Optional[Sequence[str]] = None) -> None:
        self.name = name
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        self.run_id = f"{name}-{stamp}-{uuid.uuid4().hex[:8]}"
        self.log_dir = Path(log_dir)
        self.path = self.log_dir / f"{self.run_id}.jsonl"
        self.config_hash = config_hash(config)
        self._config = redact(dict(config or {}))
        self.total_units = total_units
        self._heartbeat_s = heartbeat_s
        self._console = console if console is not None else sys.stdout
        self._repo_dir = repo_dir
        self._argv = list(sys.argv if argv is None else argv)
        self._lock = threading.RLock()  # RLock: a signal handler on this thread may log too
        self._fh: Optional[TextIO] = None
        self._t0 = time.monotonic()
        self._unit_started: dict[str, float] = {}
        self._durations: list[float] = []
        self._units_done = 0
        self._stop_heartbeat = threading.Event()
        self._heartbeat_thread: Optional[threading.Thread] = None
        self._closed = False
        self._prev_excepthook = None

    # ----- lifecycle -------------------------------------------------------------------------------

    def start(self) -> "RunLog":
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self._fh = open(self.path, "a", encoding="utf-8")
        self._console_line(f"log file: {self.path}")
        git = git_provenance(self._repo_dir)
        self._emit("run_start", msg=f"{self.name} starting", name=self.name,
                   argv=redact_argv(self._argv), config_hash=self.config_hash,
                   config=self._config, versions=library_versions(), pid=_pid(),
                   total_units=self.total_units, **git)
        self._prev_excepthook = sys.excepthook
        sys.excepthook = self._excepthook
        self._heartbeat_thread = threading.Thread(target=self._heartbeat_loop, name="runlog-heartbeat",
                                                  daemon=True)
        self._heartbeat_thread.start()
        return self

    def __enter__(self) -> "RunLog":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> bool:
        if exc_type is None:
            self.close(status="done")
        elif issubclass(exc_type, KeyboardInterrupt) or _is_signal_exit(exc):
            self.close(status="interrupted", msg=f"{exc_type.__name__}: {exc}")
        elif issubclass(exc_type, SystemExit):
            self.close(status="exited", msg=f"SystemExit: {exc}")
        else:
            self._record_exception(exc_type, exc, tb)
            self.close(status="failed", msg=f"{exc_type.__name__}: {exc}")
        return False  # never swallow the exception

    def close(self, status: str = "done", **fields: Any) -> None:
        with self._lock:
            if self._closed or self._fh is None:
                return
            self._closed = True
        self._stop_heartbeat.set()
        if self._heartbeat_thread is not None and self._heartbeat_thread is not threading.current_thread():
            self._heartbeat_thread.join(timeout=2.0)
        if sys.excepthook is self._excepthook and self._prev_excepthook is not None:
            sys.excepthook = self._prev_excepthook
        self._emit("run_end", status=status, units_done=self._units_done,
                   total_units=self.total_units, duration_s=self._elapsed(), **fields)
        with self._lock:
            self._fh.flush()
            _fsync(self._fh)
            self._fh.close()

    # ----- events ----------------------------------------------------------------------------------

    def unit_start(self, unit_id: str, **fields: Any) -> None:
        with self._lock:
            self._unit_started[unit_id] = time.monotonic()
        self._emit("unit_start", msg=f"start {unit_id}", unit=unit_id, **fields)

    def unit_end(self, unit_id: str, status: str = "done", **fields: Any) -> None:
        with self._lock:
            started = self._unit_started.pop(unit_id, None)
            duration = None if started is None else time.monotonic() - started
            if duration is not None:
                self._durations.append(duration)
            self._units_done += 1
        self._emit("unit_end", msg=f"end {unit_id} ({status})", unit=unit_id, status=status,
                   duration_s=_round(duration), units_done=self._units_done,
                   units_total=self.total_units, eta_s=self.eta_seconds(), **fields)
        with self._lock:
            _fsync(self._fh)

    def event(self, name: str, **fields: Any) -> None:
        """Free-form event (for example a checkpoint save). Field and msg strings are scrubbed."""
        self._emit(name, **fields)

    def eta_seconds(self) -> Optional[float]:
        if not self.total_units or not self._durations:
            return None
        remaining = max(self.total_units - self._units_done, 0)
        mean = sum(self._durations) / len(self._durations)
        return _round(mean * remaining)

    # ----- internals -------------------------------------------------------------------------------

    def _elapsed(self) -> float:
        return _round(time.monotonic() - self._t0)

    def _emit(self, event: str, **fields: Any) -> None:
        msg = fields.pop("msg", None)
        msg = None if msg is None else scrub_text(str(msg))
        record = {"ts": _utc_now(), "elapsed_s": self._elapsed(), "run_id": self.run_id,
                  "event": event, **redact(fields)}
        line = json.dumps(record, sort_keys=True, default=str)
        with self._lock:
            if self._fh is not None and not self._fh.closed:
                self._fh.write(line + "\n")
                self._fh.flush()
        self._console_line(f"[{record['elapsed_s']:9.1f}s] {msg or event}")

    def _console_line(self, text: str) -> None:
        print(text, file=self._console, flush=True)

    def _heartbeat_loop(self) -> None:
        while not self._stop_heartbeat.wait(self._heartbeat_s):
            with self._lock:
                in_flight = sorted(self._unit_started)
            self._emit("heartbeat", msg=f"alive: {self._units_done}/{self.total_units} units",
                       units_done=self._units_done, units_total=self.total_units,
                       eta_s=self.eta_seconds(), in_flight=in_flight)

    def _record_exception(self, exc_type, exc, tb) -> None:
        text = "".join(traceback.format_exception(exc_type, exc, tb))
        self._emit("uncaught_exception", msg=f"uncaught {exc_type.__name__}: {exc}",
                   error_type=exc_type.__name__, message=str(exc), traceback=text)

    def _excepthook(self, exc_type, exc, tb) -> None:
        if not issubclass(exc_type, KeyboardInterrupt) and not self._closed:
            self._record_exception(exc_type, exc, tb)
            self.close(status="failed", msg=f"{exc_type.__name__}: {exc}")
        if self._prev_excepthook is not None:
            self._prev_excepthook(exc_type, exc, tb)


def _is_signal_exit(exc: BaseException) -> bool:
    """True for the SystemExit(128 + signum) that ckpt.GracefulStop raises on SIGINT or SIGTERM."""
    return isinstance(exc, SystemExit) and isinstance(exc.code, int) and exc.code >= 128


def _fsync(fh: Optional[TextIO]) -> None:
    if fh is None or fh.closed:
        return
    try:
        os.fsync(fh.fileno())
    except OSError:
        pass


def _pid() -> int:
    return os.getpid()


def _round(value: Optional[float]) -> Optional[float]:
    return None if value is None else round(float(value), 3)
