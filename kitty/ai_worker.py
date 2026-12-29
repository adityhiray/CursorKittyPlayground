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
import math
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
import weakref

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

_WORKERS = weakref.WeakSet()
_WORKERS_LOCK = threading.Lock()


def stop_all_workers():
    """Emergency-stop every registered inference or diagnostic subprocess."""
    with _WORKERS_LOCK:
        workers = tuple(_WORKERS)
    for worker in workers:
        worker.emergency_stop()


class IsolationError(RuntimeError):
    """Raised when sandbox isolation cannot be verified or a runtime violation occurs."""


class WorkerCancelled(RuntimeError):
    """Ordinary request cancellation; does not create a security lockout."""


class WorkerBusy(RuntimeError):
    """A worker operation is already in flight; requests are never queued."""


class WorkerTimeout(RuntimeError):
    """An operation exceeded its complete request deadline."""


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
    # Prefer the normal host location, but restricted test/launch contexts may
    # not have write access. The probe contains only a dummy file and can use
    # the system temporary directory in that case.
    if app_support.is_dir() and os.access(app_support, os.W_OK):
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
        self._publication_lock = threading.Lock()
        self._cancel_generation = 0
        self._proc: subprocess.Popen | None = None
        self._terminating_procs: set = set()
        self._last_used = 0.0
        self._watchdog: threading.Timer | None = None
        self._seq = 0
        self._verified_pid = None
        self._model_loaded = False
        self._emergency = threading.Event()
        self._emergency_lock = threading.Lock()
        self._verification_lock = threading.Lock()
        self._spawn_lock = threading.Lock()

        self.locked_out = False
        self.last_violation: str | None = None
        self.last_checks: dict[str, str] | None = None
        self.on_unload = None
        with _WORKERS_LOCK:
            _WORKERS.add(self)

    @property
    def is_running(self) -> bool:
        with self._publication_lock:
            return self._proc is not None and self._proc.poll() is None

    @property
    def has_live_process(self) -> bool:
        """True while the active worker or any terminating worker has not exited."""
        with self._publication_lock:
            if self._proc is not None and self._proc.poll() is None:
                return True
            return any(proc.poll() is None for proc in self._terminating_procs)

    @property
    def is_ready(self) -> bool:
        """True only after startup isolation checks have completed successfully."""
        with self._publication_lock:
            return (self._proc is not None and self._proc.poll() is None
                    and self._verified_pid == self._proc.pid
                    and self.last_checks is not None
                    and set(self.last_checks) == EXPECTED_CHECKS
                    and all(value == "DENIED" for value in self.last_checks.values()))

    @property
    def model_installed(self) -> bool:
        return (self.bundle / "Contents" / "Resources" /
                "Qwen3-1.7B-Q4_K_M.gguf").is_file()

    @property
    def model_loaded(self) -> bool:
        with self._publication_lock:
            return (self._model_loaded and self._proc is not None
                    and self._proc.poll() is None and self._verified_pid == self._proc.pid)

    @property
    def pid(self):
        with self._publication_lock:
            return self._proc.pid if self._proc is not None and self._proc.poll() is None else None

    @property
    def uptime_seconds(self):
        with self._publication_lock:
            proc = self._proc
            if proc is None or proc.poll() is not None:
                return 0.0
            try:
                return max(0.0, time.monotonic() - proc._kitty_started_at)
            except AttributeError:
                return 0.0

    @property
    def idle_seconds_remaining(self):
        with self._publication_lock:
            if self._proc is None or self._proc.poll() is not None:
                return 0.0
            return max(0.0, self.idle_timeout - (time.monotonic() - self._last_used))

    def reset_after_warning(self):
        """Deliberate manual reset required after any isolation violation."""
        with self._lock:
            self.reset_after_warning_locked()

    def reset_after_warning_locked(self):
        """Reset security state while the request lock is already owned."""
        self._kill_locked()
        self.locked_out = False
        self.last_violation = None
        with self._publication_lock:
            self._emergency.clear()

    def run_serialized(self, callback):
        """Run a controller commit in worker-lock then controller-lock order."""
        with self._lock:
            return callback()

    def set_runtime_settings_locked(self, request_timeout, idle_timeout):
        """Apply controller settings while ``run_serialized`` owns the lock."""
        self.request_timeout = float(request_timeout)
        self.idle_timeout = float(idle_timeout)
        if self._proc is not None and self._proc.poll() is None:
            self._schedule_idle_watchdog_locked()

    def close(self):
        with self._lock:
            self._kill_locked()

    def emergency_stop(self):
        """Kill without waiting for the request lock (which may be inside IPC)."""
        self._emergency.set()
        with self._publication_lock:
            self._cancel_generation += 1
            proc, self._proc = self._proc, None
            if proc is not None:
                self._terminating_procs.add(proc)
            self._verified_pid = None
            self._model_loaded = False
        if proc is not None:
            try:
                proc.kill()
            except OSError:
                pass
            threading.Thread(target=self._reap_and_notify, args=(proc,),
                             name="kitty-worker-reaper", daemon=True).start()

    def _reap_and_notify(self, proc):
        exited = self._dispose_process(proc)
        should_notify = False
        with self._publication_lock:
            if exited:
                self._terminating_procs.discard(proc)
                still_alive = (
                    (self._proc is not None and self._proc.poll() is None)
                    or any(p.poll() is None for p in self._terminating_procs)
                )
                should_notify = not still_alive
        if should_notify:
            callback = self.on_unload
            if callback is not None:
                try:
                    callback()
                except Exception:
                    pass

    @staticmethod
    def _dispose_process(proc) -> bool:
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
                proc.wait(timeout=2)
            except (OSError, subprocess.TimeoutExpired):
                pass
        except OSError:
            pass
        return proc.poll() is not None

    def resume(self):
        """Allow a new explicit request after an ordinary emergency stop."""
        with self._publication_lock:
            self._emergency.clear()

    def _cancelled(self, generation):
        with self._publication_lock:
            return generation != self._cancel_generation or self._emergency.is_set()

    def close_if_idle(self):
        with self._lock:
            if self._proc is not None and (time.monotonic() - self._last_used) >= self.idle_timeout:
                self._kill_locked()

    def _kill_locked(self):
        if self._watchdog is not None:
            self._watchdog.cancel()
            self._watchdog = None
        with self._publication_lock:
            proc, self._proc = self._proc, None
            if proc is not None:
                self._terminating_procs.add(proc)
            self._verified_pid = None
            self._model_loaded = False
        if proc is None:
            return
        self._reap_and_notify(proc)

    def _trip_violation_locked(self, message: str, generation=None):
        if generation is not None and self._cancelled(generation):
            self._kill_locked()
            raise WorkerCancelled("Worker operation was cancelled.")
        self._kill_locked()
        self.locked_out = True
        self.last_violation = message
        # A security failure in any worker invalidates trust in every worker.
        stop_all_workers()
        raise IsolationError(message)

    def _schedule_idle_watchdog_locked(self):
        if self._watchdog is not None:
            self._watchdog.cancel()
        if self.idle_timeout < 0:
            return
        self._watchdog = threading.Timer(self.idle_timeout, self.close_if_idle)
        self._watchdog.daemon = True
        self._watchdog.start()

    def set_idle_timeout(self, timeout):
        timeout = float(timeout)
        if timeout < 0:
            raise ValueError("idle timeout must be non-negative")
        with self._lock:
            self.idle_timeout = timeout
            if self._proc is not None and self._proc.poll() is None:
                self._schedule_idle_watchdog_locked()

    def _exchange_locked(self, payload: dict, deadline=None, generation=None) -> dict:
        with self._publication_lock:
            proc = self._proc
        if proc is None or proc.poll() is not None:
            raise IsolationError("Worker process is not running.")

        self._seq += 1
        req_id = f"req-{self._seq}"
        wire = dict(payload, id=req_id)
        raw = (json.dumps(wire, ensure_ascii=True, separators=(",", ":")) + "\n").encode("utf-8")
        if len(raw) > MAX_REQUEST_BYTES:
            raise ValueError(f"Request exceeds {MAX_REQUEST_BYTES} bytes.")

        deadline = deadline if deadline is not None else time.monotonic() + self.request_timeout
        try:
            assert proc.stdin is not None and proc.stdout is not None
            in_fd, out_fd = proc.stdin.fileno(), proc.stdout.fileno()
            os.set_blocking(in_fd, False)
            os.set_blocking(out_fd, False)
            view = memoryview(raw)
            while view:
                if generation is not None and self._cancelled(generation):
                    raise WorkerCancelled("Worker stopped by emergency stop.")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self._request_timed_out_locked("Worker request timed out.", generation)
                _, writable, _ = select.select([], [in_fd], [], remaining)
                if not writable:
                    self._request_timed_out_locked("Worker request timed out.", generation)
                try:
                    written = os.write(in_fd, view)
                except BlockingIOError:
                    continue
                view = view[written:]

            line = bytearray()
            while len(line) <= MAX_RESPONSE_BYTES:
                if generation is not None and self._cancelled(generation):
                    raise WorkerCancelled("Worker stopped by emergency stop.")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self._request_timed_out_locked("Worker response timed out.", generation)
                ready, _, _ = select.select([out_fd], [], [], remaining)
                if not ready:
                    self._request_timed_out_locked("Worker response timed out.", generation)
                chunk = os.read(out_fd, min(4096, MAX_RESPONSE_BYTES + 1 - len(line)))
                if not chunk:
                    break
                line.extend(chunk)
                if b"\n" in chunk:
                    break
            line = bytes(line)
            if not line:
                self._kill_locked()
                raise RuntimeError("Worker exited unexpectedly.")
            if len(line) > MAX_RESPONSE_BYTES or not line.endswith(b"\n"):
                self._trip_violation_locked("Oversized or unterminated worker response.", generation)

            data = json.loads(line.decode("utf-8"))
        except IsolationError:
            raise
        except RuntimeError:
            if self._emergency.is_set():
                self._kill_locked()
                raise
            raise
        except Exception as exc:
            if generation is not None and self._cancelled(generation):
                self._kill_locked()
                raise WorkerCancelled("Worker stopped by emergency stop.") from exc
            self._trip_violation_locked(f"Worker IPC error: {exc}", generation)

        if not isinstance(data, dict) or data.get("id") != req_id:
            self._trip_violation_locked("Worker returned mismatched or malformed response.", generation)

        self._last_used = time.monotonic()
        return data

    def _request_timed_out_locked(self, message, generation):
        if generation is not None and self._cancelled(generation):
            self._kill_locked()
            raise WorkerCancelled("Worker request was cancelled.")
        self._kill_locked()
        raise WorkerTimeout(message)

    def _run_startup_self_check_locked(self, deadline=None, generation=None):
        with ExitStack() as stack:
            parent = _probe_parent_dir()
            try:
                probe = tempfile.TemporaryDirectory(prefix=".kitty-worker-probe-", dir=parent)
            except PermissionError:
                probe = tempfile.TemporaryDirectory(prefix=".kitty-worker-probe-")
            tmp_dir = Path(stack.enter_context(probe))
            os.chmod(tmp_dir, 0o700)
            dummy = tmp_dir / "dummy.txt"
            dummy.write_text("CursorKitty synthetic isolation probe. No private data.\n", encoding="utf-8")
            os.chmod(dummy, 0o600)

            tcp4 = _bind_loopback(stack, socket.AF_INET, socket.SOCK_STREAM)
            udp4 = _bind_loopback(stack, socket.AF_INET, socket.SOCK_DGRAM)
            tcp6 = _bind_loopback(stack, socket.AF_INET6, socket.SOCK_STREAM)
            udp6 = _bind_loopback(stack, socket.AF_INET6, socket.SOCK_DGRAM)

            if generation is not None and self._cancelled(generation):
                raise WorkerCancelled("Worker startup was cancelled.")
            resp = self._exchange_locked({
                "op": "self_check",
                "probe_path": str(dummy),
                "tcp4_port": tcp4,
                "udp4_port": udp4,
                "tcp6_port": tcp6,
                "udp6_port": udp6,
            }, deadline=deadline, generation=generation)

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
                f"Worker failed startup isolation self-check (not denied: {', '.join(failed)}).",
                generation,
            )
        self.last_checks = dict(checks)

    def _ensure_started_locked(self, deadline=None, generation=None):
        if generation is None:
            with self._publication_lock:
                generation = self._cancel_generation
        if self.locked_out:
            raise IsolationError(
                f"Worker is locked out after isolation violation ({self.last_violation}). "
                "Call reset_after_warning() after reviewing."
            )
        if self._cancelled(generation):
            raise WorkerCancelled("Worker startup was cancelled.")
        with self._publication_lock:
            if self._proc is not None and self._proc.poll() is None:
                return

        try:
            if deadline is None:
                deadline = time.monotonic() + self.request_timeout
            if not self._verification_lock.acquire(blocking=False):
                raise WorkerBusy("Worker verification is already in flight.")
            verified = threading.Event()
            result = []

            def verify():
                try:
                    result.append((True, self._verify_fn(self.bundle)))
                except BaseException as exc:
                    result.append((False, exc))
                finally:
                    verified.set()
                    self._verification_lock.release()

            try:
                threading.Thread(target=verify, name="kitty-worker-verification", daemon=True).start()
            except BaseException:
                self._verification_lock.release()
                raise
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not verified.wait(remaining):
                raise WorkerTimeout("Worker verification exceeded request deadline.")
            ok, value = result[0]
            if not ok:
                raise value
            exe = value
            if time.monotonic() >= deadline:
                raise WorkerTimeout("Worker verification exceeded request deadline.")
        except IsolationError as exc:
            if self._cancelled(generation):
                raise WorkerCancelled("Worker verification was cancelled.") from exc
            self.locked_out = True
            self.last_violation = str(exc)
            raise
        except (WorkerBusy, WorkerCancelled, WorkerTimeout):
            raise
        except Exception as exc:
            if self._cancelled(generation):
                raise WorkerCancelled("Worker verification was cancelled.") from exc
            self._trip_violation_locked(f"Worker verification failed: {exc}")

        if not self._spawn_lock.acquire(blocking=False):
            raise WorkerBusy("Worker process creation is already in flight.")
        spawn_done = threading.Event()
        spawn_result = []

        def spawn_process():
            proc = None
            try:
                if self._cancelled(generation):
                    spawn_result.append((False, WorkerCancelled("Worker startup was cancelled.")))
                    return
                proc = subprocess.Popen(
                    [str(exe)],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    env={"PATH": "/usr/bin:/bin"},
                    close_fds=True,
                )
                try:
                    os.setpriority(os.PRIO_PROCESS, proc.pid, 10)
                except (AttributeError, OSError):
                    pass
                proc._kitty_started_at = time.monotonic()
                with self._publication_lock:
                    cancelled = generation != self._cancel_generation or self._emergency.is_set()
                    if not cancelled:
                        self._proc = proc
                        self._verified_pid = None
                        self.last_checks = None
                if cancelled:
                    self._dispose_process(proc)
                    spawn_result.append((False, WorkerCancelled("Worker startup was cancelled.")))
                else:
                    spawn_result.append((True, proc))
            except BaseException as exc:
                spawn_result.append((False, exc))
            finally:
                spawn_done.set()
                self._spawn_lock.release()

        try:
            threading.Thread(target=spawn_process, name="kitty-worker-process-start", daemon=True).start()
        except BaseException:
            self._spawn_lock.release()
            raise
        while not spawn_done.is_set():
            remaining = deadline - time.monotonic()
            if self._cancelled(generation):
                raise WorkerCancelled("Worker startup was cancelled.")
            if remaining <= 0:
                self.emergency_stop()
                raise WorkerTimeout("Worker process creation exceeded request deadline.")
            spawn_done.wait(min(remaining, 0.05))
        ok, value = spawn_result[0]
        if not ok:
            if isinstance(value, (WorkerCancelled, WorkerTimeout, WorkerBusy)):
                raise value
            if self._cancelled(generation):
                raise WorkerCancelled("Worker process creation was cancelled.") from value
            if isinstance(value, OSError):
                self._trip_violation_locked(f"Failed to launch worker binary: {value}")
            raise value

        try:
            self._run_startup_self_check_locked(deadline, generation)
        except WorkerCancelled:
            self._kill_locked()
            raise
        except IsolationError:
            raise
        except Exception as exc:
            self._trip_violation_locked(f"Worker startup isolation probe failed: {exc}")
        with self._publication_lock:
            proc = self._proc
            cancelled = generation != self._cancel_generation or self._emergency.is_set()
            if proc is None or proc.poll() is not None or cancelled:
                raise WorkerCancelled("Worker startup was cancelled.")
            self._verified_pid = proc.pid

    def verify_isolation(self) -> dict[str, str]:
        """Start the worker (if needed) and return its verified 10-check isolation matrix."""
        if not self._lock.acquire(blocking=False):
            raise WorkerBusy("A worker operation is already in flight.")
        try:
            with self._publication_lock:
                generation = self._cancel_generation
            deadline = time.monotonic() + self.request_timeout
            self._ensure_started_locked(deadline, generation)
            assert self.last_checks is not None
            self._last_used = time.monotonic()
            self._schedule_idle_watchdog_locked()
            return dict(self.last_checks)
        finally:
            self._lock.release()

    def ping(self) -> bool:
        if not self._lock.acquire(blocking=False):
            raise WorkerBusy("A worker operation is already in flight.")
        try:
            with self._publication_lock:
                generation = self._cancel_generation
            deadline = time.monotonic() + self.request_timeout
            self._ensure_started_locked(deadline, generation)
            resp = self._exchange_locked({"op": "ping"}, deadline, generation)
            result = resp.get("ok") is True and resp.get("pong") is True
            self._last_used = time.monotonic()
            self._schedule_idle_watchdog_locked()
            return result
        finally:
            self._lock.release()

    def classify_synthetic(
        self, basename: str, extension: str = "", snippet: str = "", *, defer_idle_unload=False
    ) -> WorkerProposal:
        """Send bounded synthetic text to the isolated worker and validate its proposal."""
        if not valid_basename(basename):
            raise ValueError("Use an ordinary basename only, without paths or hidden names.")
        if not isinstance(extension, str) or len(extension) > 24:
            raise ValueError("Invalid extension.")
        if not isinstance(snippet, str):
            raise ValueError("Snippet must be a string.")

        clean_snippet = snippet[:MAX_SNIPPET_CHARS]
        if not self._lock.acquire(blocking=False):
            raise WorkerBusy("A worker operation is already in flight.")
        generation = None
        try:
            with self._publication_lock:
                generation = self._cancel_generation
            deadline = time.monotonic() + self.request_timeout
            self._ensure_started_locked(deadline, generation)
            resp = self._exchange_locked({
                "op": "classify",
                "basename": basename,
                "extension": extension,
                "snippet": clean_snippet,
            }, deadline, generation)
            if resp.get("ok") is not True:
                raise RuntimeError(str(resp.get("error", "Worker rejected request.")))

            proposed = resp.get("proposed_basename")
            destination = resp.get("destination")
            reason = resp.get("reason")

            if not isinstance(proposed, str) or not valid_basename(proposed):
                self._trip_violation_locked("Worker proposed an unsafe filename.", generation)
            if not isinstance(destination, str) or destination not in ALLOWED_DESTINATIONS:
                self._trip_violation_locked("Worker proposed an unrecognized destination category.", generation)
            if (
                not isinstance(reason, str)
                or not 1 <= len(reason) <= 240
                or any(unicodedata.category(c).startswith("C") for c in reason)
            ):
                self._trip_violation_locked("Worker returned an invalid reason string.", generation)

            result = WorkerProposal(
                proposed_basename=proposed,
                destination=destination,
                reason=reason,
            )
            self._last_used = time.monotonic()
            if not defer_idle_unload:
                self._schedule_idle_watchdog_locked()
            return result
        finally:
            self._lock.release()

    def infer_synthetic(self, prompt, *, cpu_threads, context_tokens,
                        max_generated_tokens, gpu_offload_layers=0,
                        defer_idle_unload=False, before_model_load=None):
        """Run bounded synthetic prompt text through the bundled local model."""
        if not isinstance(prompt, str) or not prompt or len(prompt.encode("utf-8")) > MAX_SNIPPET_CHARS:
            raise ValueError("Synthetic prompt must be non-empty and within the worker text limit.")
        if (type(cpu_threads) is not int or not 1 <= cpu_threads <= 16 or
                type(context_tokens) is not int or not 1024 <= context_tokens <= 8192 or
                type(max_generated_tokens) is not int or not 1 <= max_generated_tokens <= 512 or
                type(gpu_offload_layers) is not int or gpu_offload_layers != 0):
            raise ValueError("Invalid CPU-only inference settings.")
        if not self._lock.acquire(blocking=False):
            raise WorkerBusy("A worker operation is already in flight.")
        try:
            with self._publication_lock:
                generation = self._cancel_generation
            deadline = time.monotonic() + self.request_timeout
            # The worker lock serializes this check with idle unloading. A
            # model cannot be unloaded between admission and a new load.
            if not self.model_loaded and before_model_load is not None:
                before_model_load()
            self._ensure_started_locked(deadline, generation)
            response = self._exchange_locked({
                "op": "infer",
                "prompt": prompt,
                "cpu_threads": cpu_threads,
                "context_tokens": context_tokens,
                "max_generated_tokens": max_generated_tokens,
                "gpu_offload_layers": gpu_offload_layers,
            }, deadline, generation)
            if response.get("ok") is not True:
                raise RuntimeError(str(response.get("error", "Local inference failed.")))
            result = {
                key: response.get(key) for key in (
                    "text", "load_time_ms", "inference_time_ms", "prompt_tokens",
                    "generated_tokens", "tokens_per_second", "cpu_percent",
                )
            }
            if not isinstance(result["text"], str) or not result["text"]:
                raise RuntimeError("Local model returned an empty or malformed response.")
            for key in ("load_time_ms", "inference_time_ms", "tokens_per_second", "cpu_percent"):
                value = result[key]
                if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
                    raise IsolationError(f"Worker returned invalid inference metric: {key}.")
            for key in ("prompt_tokens", "generated_tokens"):
                if type(result[key]) is not int or result[key] < 0:
                    raise IsolationError(f"Worker returned invalid inference metric: {key}.")
            if response.get("model_loaded") is not True:
                raise IsolationError("Worker did not confirm the model-loaded state.")
            with self._publication_lock:
                if generation != self._cancel_generation or self._emergency.is_set():
                    raise WorkerCancelled("Worker stopped before publishing inference status.")
                self._model_loaded = True
            self._last_used = time.monotonic()
            if not defer_idle_unload:
                self._schedule_idle_watchdog_locked()
            return result
        finally:
            self._lock.release()

    def finish_activity(self):
        """Schedule idle unloading after the controller's final resource check."""
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                self._last_used = time.monotonic()
                self._schedule_idle_watchdog_locked()
