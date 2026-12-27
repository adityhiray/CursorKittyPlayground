"""Fail-closed supervisor for CursorKitty's sandboxed offline AI worker (Phase 2A).

Guarantees:
- Verifies strict macOS code signature and exact minimal App Sandbox entitlements
  before spawning the worker.
- Launches with close_fds=True and a minimal stripped environment (no inherited
  handles, tokens, or network helpers).
- Executes a mandatory 10-check startup isolation self-probe (8 loopback network
  probes + outside file read/write) and refuses startup unless ALL 10 are DENIED.
- Enforces bounded JSON-lines IPC (16 KiB request cap, 4 KiB response cap,
  request timeout) and automatic shutdown after 120 seconds of inactivity.
- Fail-closed lockout: any isolation or protocol violation kills the worker,
  closes all pipes, discards pending operations, and requires a deliberate
  reset_after_warning() call before restarting.
- Synthetic-only in Phase 2A: no LLM bundled, no real user files read or moved.
"""
from contextlib import ExitStack
from dataclasses import dataclass
import json
import os
from pathlib import Path
import plistlib
import re
import select
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata

EXPECTED_ENTITLEMENTS = {"com.apple.security.app-sandbox": True}
EXPECTED_CHECKS = frozenset({
    "tcp4_out", "udp4_out", "tcp6_out", "udp6_out",
    "tcp4_listen", "udp4_bind", "tcp6_listen", "udp6_bind",
    "outside_read", "outside_write",
})
ALLOWED_DESTINATIONS = frozenset({
    "Study / Research", "Finance", "Career", "Travel",
    "Documents", "Spreadsheets", "Presentations",
    "Images", "Videos", "Audio", "Archives", "Code",
    "Needs review",
})

MAX_REQUEST_BYTES = 16_384
MAX_RESPONSE_BYTES = 4_096
MAX_SNIPPET_CHARS = 4_000
IDLE_TIMEOUT_SEC = 120.0
REQUEST_TIMEOUT_SEC = 15.0

DEFAULT_BUNDLE = Path(__file__).resolve().parents[1] / "worker" / "build" / "KittyAIWorker.app"


class IsolationError(RuntimeError):
    """Raised when sandbox isolation cannot be verified or a runtime violation occurs."""


@dataclass(frozen=True)
class WorkerProposal:
    proposed_basename: str
    destination: str
    reason: str


def valid_basename(name: str) -> bool:
    if not isinstance(name, str) or not 1 <= len(name) <= 255 or name in (".", ".."):
        return False
    return (
        not any(c in name for c in "/\\:")
        and not name.startswith(".")
        and not any(unicodedata.category(c).startswith("C") for c in name)
    )


def verify_worker_bundle(bundle: Path) -> Path:
    """Verify macOS strict signature and exact minimal sandbox entitlements."""
    if sys.platform != "darwin":
        raise IsolationError("Sandboxed worker verification requires macOS.")

    bundle = Path(bundle).resolve()
    exe = bundle / "Contents" / "MacOS" / "KittyAIWorker"
    if not bundle.is_dir() or not exe.is_file():
        raise IsolationError(f"Worker bundle not found: {bundle}")

    try:
        subprocess.run(
            ["/usr/bin/codesign", "--verify", "--strict", "--deep", str(bundle)],
            check=True,
            capture_output=True,
            timeout=15,
        )
        res = subprocess.run(
            ["/usr/bin/codesign", "-d", "--entitlements", ":-", str(bundle)],
            check=True,
            capture_output=True,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise IsolationError(f"Code signature check failed: {exc}") from exc

    match = re.search(rb"<\?xml.*?</plist>", res.stdout + res.stderr, re.S)
    if not match:
        raise IsolationError("Sandbox entitlements plist missing from worker signature.")
    try:
        actual = plistlib.loads(match.group())
    except Exception as exc:
        raise IsolationError(f"Could not parse worker entitlements: {exc}") from exc

    if actual != EXPECTED_ENTITLEMENTS:
        raise IsolationError(
            f"Worker entitlements differ from minimal sandbox profile: {sorted(actual)}"
        )
    return exe


def _bind_loopback(stack: ExitStack, family: int, kind: int) -> int:
    sock = stack.enter_context(socket.socket(family, kind))
    host = "127.0.0.1" if family == socket.AF_INET else "::1"
    sock.bind((host, 0))
    if kind == socket.SOCK_STREAM:
        sock.listen(4)
    return int(sock.getsockname()[1])


def _probe_parent_dir() -> Path | None:
    app_support = Path.home() / "Library" / "Application Support"
    if app_support.is_dir():
        return app_support
    return None


class SandboxedWorkerClient:
    """Fail-closed supervisor managing the isolated offline AI worker process."""

    def __init__(
        self,
        bundle: Path = DEFAULT_BUNDLE,
        idle_timeout: float = IDLE_TIMEOUT_SEC,
        request_timeout: float = REQUEST_TIMEOUT_SEC,
        verify_fn=None,
    ):
        self.bundle = Path(bundle)
        self.idle_timeout = float(idle_timeout)
        self.request_timeout = float(request_timeout)
        self._verify_fn = verify_fn or verify_worker_bundle

        self._lock = threading.Lock()
        self._proc: subprocess.Popen | None = None
        self._last_used = 0.0
        self._watchdog: threading.Timer | None = None
        self._seq = 0

        self.locked_out = False
        self.last_violation: str | None = None
        self.last_checks: dict[str, str] | None = None

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._proc is not None and self._proc.poll() is None

    def reset_after_warning(self):
        """Deliberate manual reset required after any isolation violation."""
        with self._lock:
            self._kill_locked()
            self.locked_out = False
            self.last_violation = None

    def close(self):
        with self._lock:
            self._kill_locked()

    def close_if_idle(self):
        with self._lock:
            if self._proc is not None and (time.monotonic() - self._last_used) >= self.idle_timeout:
                self._kill_locked()

    def _kill_locked(self):
        if self._watchdog is not None:
            self._watchdog.cancel()
            self._watchdog = None
        proc, self._proc = self._proc, None
        if proc is None:
            return
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        if proc.poll() is None:
            try:
                proc.kill()
                proc.wait(timeout=2)
            except (OSError, subprocess.TimeoutExpired):
                pass

    def _trip_violation_locked(self, message: str):
        self._kill_locked()
        self.locked_out = True
        self.last_violation = message
        raise IsolationError(message)

    def _schedule_idle_watchdog_locked(self):
        if self._watchdog is not None:
            self._watchdog.cancel()
        if self.idle_timeout <= 0:
            return
        self._watchdog = threading.Timer(self.idle_timeout, self.close_if_idle)
        self._watchdog.daemon = True
        self._watchdog.start()

    def _exchange_locked(self, payload: dict) -> dict:
        if self._proc is None or self._proc.poll() is not None:
            raise IsolationError("Worker process is not running.")

        self._seq += 1
        req_id = f"req-{self._seq}"
        wire = dict(payload, id=req_id)
        raw = (json.dumps(wire, ensure_ascii=True, separators=(",", ":")) + "\n").encode("utf-8")
        if len(raw) > MAX_REQUEST_BYTES:
            raise ValueError(f"Request exceeds {MAX_REQUEST_BYTES} bytes.")

        try:
            assert self._proc.stdin is not None and self._proc.stdout is not None
            self._proc.stdin.write(raw)
            self._proc.stdin.flush()

            ready, _, _ = select.select([self._proc.stdout], [], [], self.request_timeout)
            if not ready:
                self._trip_violation_locked("Worker response timed out.")

            line = self._proc.stdout.readline(MAX_RESPONSE_BYTES + 1)
            if not line:
                self._kill_locked()
                raise RuntimeError("Worker exited unexpectedly.")
            if len(line) > MAX_RESPONSE_BYTES or not line.endswith(b"\n"):
                self._trip_violation_locked("Oversized or unterminated worker response.")

            data = json.loads(line.decode("utf-8"))
        except IsolationError:
            raise
        except RuntimeError:
            raise
        except Exception as exc:
            self._trip_violation_locked(f"Worker IPC error: {exc}")

        if not isinstance(data, dict) or data.get("id") != req_id:
            self._trip_violation_locked("Worker returned mismatched or malformed response.")

        self._last_used = time.monotonic()
        self._schedule_idle_watchdog_locked()
        return data

    def _run_startup_self_check_locked(self):
        with ExitStack() as stack:
            parent = _probe_parent_dir()
            tmp_dir = Path(
                stack.enter_context(
                    tempfile.TemporaryDirectory(prefix=".kitty-worker-probe-", dir=parent)
                )
            )
            os.chmod(tmp_dir, 0o700)
            dummy = tmp_dir / "dummy.txt"
            dummy.write_text("CursorKitty synthetic isolation probe. No private data.\n", encoding="utf-8")
            os.chmod(dummy, 0o600)

            tcp4 = _bind_loopback(stack, socket.AF_INET, socket.SOCK_STREAM)
            udp4 = _bind_loopback(stack, socket.AF_INET, socket.SOCK_DGRAM)
            tcp6 = _bind_loopback(stack, socket.AF_INET6, socket.SOCK_STREAM)
            udp6 = _bind_loopback(stack, socket.AF_INET6, socket.SOCK_DGRAM)

            resp = self._exchange_locked({
                "op": "self_check",
                "probe_path": str(dummy),
                "tcp4_port": tcp4,
                "udp4_port": udp4,
                "tcp6_port": tcp6,
                "udp6_port": udp6,
            })

        checks = resp.get("checks")
        if (
            resp.get("ok") is not True
            or resp.get("sandbox_enforced") is not True
            or not isinstance(checks, dict)
            or set(checks) != EXPECTED_CHECKS
            or any(checks[k] != "DENIED" for k in EXPECTED_CHECKS)
        ):
            self.last_checks = checks if isinstance(checks, dict) else None
            failed = sorted(
                k for k in EXPECTED_CHECKS
                if not isinstance(checks, dict) or checks.get(k) != "DENIED"
            )
            self._trip_violation_locked(
                f"Worker failed startup isolation self-check (not denied: {', '.join(failed)})."
            )
        self.last_checks = dict(checks)

    def _ensure_started_locked(self):
        if self.locked_out:
            raise IsolationError(
                f"Worker is locked out after isolation violation ({self.last_violation}). "
                "Call reset_after_warning() after reviewing."
            )
        if self._proc is not None and self._proc.poll() is None:
            return

        try:
            exe = self._verify_fn(self.bundle)
        except IsolationError as exc:
            self.locked_out = True
            self.last_violation = str(exc)
            raise

        try:
            self._proc = subprocess.Popen(
                [str(exe)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env={"PATH": "/usr/bin:/bin"},
                close_fds=True,
            )
        except OSError as exc:
            self._trip_violation_locked(f"Failed to launch worker binary: {exc}")

        self._run_startup_self_check_locked()

    def verify_isolation(self) -> dict[str, str]:
        """Start the worker (if needed) and return its verified 10-check isolation matrix."""
        with self._lock:
            self._ensure_started_locked()
            assert self.last_checks is not None
            return dict(self.last_checks)

    def ping(self) -> bool:
        with self._lock:
            self._ensure_started_locked()
            resp = self._exchange_locked({"op": "ping"})
            return resp.get("ok") is True and resp.get("pong") is True

    def classify_synthetic(
        self, basename: str, extension: str = "", snippet: str = ""
    ) -> WorkerProposal:
        """Send bounded synthetic text to the isolated worker and validate its proposal."""
        if not valid_basename(basename):
            raise ValueError("Use an ordinary basename only, without paths or hidden names.")
        if not isinstance(extension, str) or len(extension) > 24:
            raise ValueError("Invalid extension.")
        if not isinstance(snippet, str):
            raise ValueError("Snippet must be a string.")

        clean_snippet = snippet[:MAX_SNIPPET_CHARS]
        with self._lock:
            self._ensure_started_locked()
            resp = self._exchange_locked({
                "op": "classify",
                "basename": basename,
                "extension": extension,
                "snippet": clean_snippet,
            })
            if resp.get("ok") is not True:
                raise RuntimeError(str(resp.get("error", "Worker rejected request.")))

            proposed = resp.get("proposed_basename")
            destination = resp.get("destination")
            reason = resp.get("reason")

            if not isinstance(proposed, str) or not valid_basename(proposed):
                self._trip_violation_locked("Worker proposed an unsafe filename.")
            if not isinstance(destination, str) or destination not in ALLOWED_DESTINATIONS:
                self._trip_violation_locked("Worker proposed an unrecognized destination category.")
            if (
                not isinstance(reason, str)
                or not 1 <= len(reason) <= 240
                or any(unicodedata.category(c).startswith("C") for c in reason)
            ):
                self._trip_violation_locked("Worker returned an invalid reason string.")

            return WorkerProposal(
                proposed_basename=proposed,
                destination=destination,
                reason=reason,
            )
