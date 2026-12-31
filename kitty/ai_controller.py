"""Opt-in, bounded lifecycle and resource controller for the synthetic worker."""
from concurrent.futures import Future
from enum import Enum
import math
import threading

from .ai_config import AIResourceConfig, load_config, save_config
from .ai_worker import IsolationError, SandboxedWorkerClient, WorkerCancelled


class AIState(str, Enum):
    DISABLED = "Disabled"
    STANDBY = "Standby"
    LOADING = "Loading"
    PROCESSING = "Processing"
    WAITING_FOR_RESOURCES = "Waiting for resources"
    IDLE = "Idle"
    SECURITY_LOCKOUT = "Security lockout"
    ERROR = "Error"


class ResourceViolation(RuntimeError):
    """Ordinary resource refusal or shutdown, never an isolation violation."""


MEMORY_RESERVE_GB = 1.5


def estimate_model_allocation_gb(config):
    """Planning estimate for a Q4 model plus context/KV overhead, not a hard cap."""
    params_b = {"qwen3-1.7b": 1.7, "qwen3-4b-instruct-2507": 4.0}[config.model]
    weights = params_b * 0.62
    context_kv = config.context_tokens * 0.00015
    gpu_workspace = 0.35 if config.gpu_acceleration else 0.0
    return weights + context_kv + gpu_workspace


class AIResourceController:
    """Owns inference permission, worker lifecycle, request admission and monitoring."""
    def __init__(self, config=None, worker=None, measure_resources=None, config_path=None,
                 low_power_mode=None, memory_pressure=None, monitor_interval=0.25,
                 estimate_allocation=None, hardware_validator=None, other_model_active=None):
        self.config_path = config_path
        self.last_error = None
        self.last_runtime_metrics = None
        if config is None:
            try:
                config = load_config(config_path)
            except Exception as exc:
                # Broken local preferences must never prevent the pet UI from starting.
                config = AIResourceConfig(enabled=False)
                self.last_error = f"AI settings are invalid; AI remains disabled: {exc}"
        try:
            self.config = config.validate()
        except Exception as exc:
            self.config = AIResourceConfig(enabled=False)
            self.last_error = f"AI settings are invalid; AI remains disabled: {exc}"
        if self.last_error:
            self.config = AIResourceConfig(enabled=False)

        self.worker = worker or SandboxedWorkerClient(
            request_timeout=self.config.request_timeout_seconds,
            idle_timeout=self.config.idle_unload_seconds,
        )
        if hasattr(self.worker, "request_timeout"):
            self.worker.request_timeout = self.config.request_timeout_seconds
        if hasattr(self.worker, "set_idle_timeout"):
            self.worker.set_idle_timeout(self.config.idle_unload_seconds)
        if self.config.security_lockout:
            self.worker.locked_out = True
            self.worker.last_violation = self.worker.last_violation or "Persisted security lockout"
        self.measure_resources = measure_resources or (
            lambda: {"system_available_gb": 0.0, "process_rss_gb": 0.0, "process_footprint_gb": 0.0}
        )
        self.low_power_mode = low_power_mode or (lambda: False)
        self.memory_pressure = memory_pressure or (lambda: False)
        self.other_model_active = other_model_active
        self.monitor_interval = self._positive_interval(monitor_interval)
        self.estimate_allocation = estimate_allocation or estimate_model_allocation_gb
        self.hardware_validator = hardware_validator
        if self.hardware_validator is not None:
            try:
                self.hardware_validator(self.config)
            except Exception as exc:
                self.config = AIResourceConfig(enabled=False, security_lockout=self.config.security_lockout)
                self.last_error = f"AI settings are unsupported on this hardware; AI remains disabled: {exc}"

        self._control_lock = threading.Lock()
        self._config_serialization_lock = threading.Lock()
        self._config_async_slot = threading.Lock()
        self._state_lock = threading.Lock()
        self._request_slot = threading.Lock()
        self._generation = 0
        self._emergency = threading.Event()
        self._monitor_stop = threading.Event()
        self._monitor_thread = None
        self._resource_blocked = False
        self._active_ram_budget_gb = None
        self._active_rss_budget_gb = None
        self.active_profile_name = None
        self._profile_owner_token = None
        self._security_generation = 1 if self.worker.locked_out else 0
        self.state = (AIState.SECURITY_LOCKOUT if self.worker.locked_out else
                      AIState.STANDBY if self.config.enabled else AIState.DISABLED)
        self.worker.on_unload = self._worker_unloaded

    @property
    def model_installed(self):
        return (self.config.model == "qwen3-1.7b"
                and bool(getattr(self.worker, "model_installed", False)))

    @property
    def lifecycle_generation(self):
        """Monotonic token used by UI clients to discard stale model actions."""
        with self._control_lock:
            return self._generation

    @property
    def model_loaded(self):
        return self.config.model == "qwen3-1.7b" and bool(getattr(self.worker, "model_loaded", False))

    @property
    def model_status(self):
        if not self.model_installed:
            return "Model not installed"
        if self.model_loaded:
            return "Loaded"
        if self.state == AIState.LOADING:
            return "Loading"
        return "Not loaded"

    @staticmethod
    def _positive_interval(value):
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
            raise ValueError("monitor interval must be a positive finite number")
        return float(value)

    def _set_state(self, state):
        with self._state_lock:
            # Lockout takes precedence over routine lifecycle transitions.
            if self.worker.locked_out:
                self.state = AIState.SECURITY_LOCKOUT
            elif not self.config.enabled or self._emergency.is_set():
                self.state = AIState.DISABLED
            elif self._resource_blocked:
                self.state = AIState.ERROR
            else:
                self.state = state

    def _worker_unloaded(self):
        with self._state_lock:
            if self.worker.locked_out:
                self.state = AIState.SECURITY_LOCKOUT
            # Ignore stale unload callbacks while a replacement request owns
            # the active adaptive profile, memory ceilings, and shared model lock.
            if self._profile_owner_token is not None:
                return
            self._active_ram_budget_gb = None
            self._active_rss_budget_gb = None
            self.active_profile_name = None
            if not self.worker.locked_out and self.config.enabled and self.state in (AIState.IDLE, AIState.PROCESSING):
                self.state = AIState.STANDBY
        self._release_model_lock()

    def _release_model_lock(self):
        # Never release the cross-process lock while any worker process is
        # still alive or awaiting termination confirmation.
        if bool(getattr(self.worker, "has_live_process", getattr(self.worker, "is_running", False))):
            return
        releaser = getattr(self.measure_resources, "release_model_lock", None)
        if callable(releaser):
            try:
                releaser()
            except Exception:
                pass

    @staticmethod
    def _valid_measurement(value, name):
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
            raise ResourceViolation(f"Invalid resource measurement: {name}.")
        return float(value)

    def _sample(self):
        try:
            try:
                metrics = self.measure_resources(self.worker.pid)
            except TypeError:
                metrics = self.measure_resources()
        except Exception as exc:
            raise ResourceViolation(f"Resource measurement failed: {exc}") from exc
        if not isinstance(metrics, dict):
            raise ResourceViolation("Invalid resource measurement: sampler must return a dict.")
        if "system_available_gb" not in metrics:
            raise ResourceViolation("System-wide available memory measurement is unavailable.")
        available = metrics["system_available_gb"]
        rss = metrics.get("process_rss_gb")
        footprint = metrics.get("process_footprint_gb")
        return {
            "system_available_gb": None if available is None else self._valid_measurement(available, "system available memory"),
            "process_rss_gb": None if rss is None else self._valid_measurement(rss, "worker RSS"),
            "process_footprint_gb": None if footprint is None else self._valid_measurement(footprint, "worker physical footprint"),
        }

    def _check_restrictions(self):
        try:
            low_power = self.low_power_mode() if self.config.restrict_low_power_mode else False
            pressure = self.memory_pressure() if self.config.restrict_system_memory_pressure else False
        except Exception as exc:
            raise ResourceViolation(f"System resource restriction check failed: {exc}") from exc
        if not isinstance(low_power, bool) or not isinstance(pressure, bool):
            raise ResourceViolation("System resource restriction measurement is invalid.")
        if low_power:
            raise ResourceViolation("Inference stopped during Low Power Mode.")
        if pressure:
            raise ResourceViolation("Inference stopped during system memory pressure.")

    def _preload_admit(self, *, effective_budget_gb=None, effective_context_tokens=None):
        """Require estimated allocation plus reserve before any worker startup."""
        self._check_restrictions()
        if self.other_model_active is not None:
            try:
                other = self.other_model_active(self.worker.pid)
            except TypeError:
                other = self.other_model_active()
            except Exception as exc:
                raise ResourceViolation(f"Could not check active local model workers: {exc}") from exc
            if other:
                raise ResourceViolation("Another CursorKitty local model worker is active; wait for it to unload or stop it first.")
        acquirer = getattr(self.measure_resources, "try_acquire_model_lock", None)
        if callable(acquirer):
            try:
                acquired = acquirer()
            except Exception as exc:
                raise ResourceViolation(f"Shared model-load lock failed: {exc}") from exc
            if acquired is not True:
                raise ResourceViolation("Shared model-load lock is unavailable or held by another CursorKitty assistant; refusing to load.")
        try:
            metrics = self._sample()
            if metrics["system_available_gb"] is None:
                raise ResourceViolation("System-wide available memory measurement is unavailable.")
            budget_gb = float(self.config.ram_budget_gb if effective_budget_gb is None else effective_budget_gb)
            est_cfg = (self.config if effective_context_tokens is None else
                       AIResourceConfig(**{**self.config.__dict__, "context_tokens": int(effective_context_tokens)}))
            try:
                estimated = self._valid_measurement(self.estimate_allocation(est_cfg), "estimated model allocation")
            except ResourceViolation:
                raise
            except Exception as exc:
                raise ResourceViolation(f"Model allocation estimate failed: {exc}") from exc
            if estimated > budget_gb:
                raise ResourceViolation("Estimated model allocation exceeds the configured RAM budget.")
            if metrics["system_available_gb"] < budget_gb + MEMORY_RESERVE_GB:
                raise ResourceViolation("Insufficient available memory for configured budget and system reserve.")
        except BaseException:
            self._release_model_lock()
            raise

    def _runtime_check(self, *, effective_budget_gb=None, effective_rss_budget_gb=None):
        """After load, enforce worker footprint, RSS ceiling, and system reserve."""
        self._check_restrictions()
        with self._state_lock:
            active_budget = self._active_ram_budget_gb
            active_rss_budget = getattr(self, "_active_rss_budget_gb", None)
        footprint_budget = float(
            effective_budget_gb if effective_budget_gb is not None
            else active_budget if active_budget is not None
            else self.config.ram_budget_gb
        )
        rss_budget = float(
            effective_rss_budget_gb if effective_rss_budget_gb is not None
            else active_rss_budget if active_rss_budget is not None
            else footprint_budget
        )
        metrics = self._sample()
        if metrics["process_rss_gb"] is None:
            raise ResourceViolation("Worker RSS measurement is unavailable.")
        if metrics["process_footprint_gb"] is None:
            raise ResourceViolation("Worker physical footprint measurement is unavailable.")
        if metrics["system_available_gb"] is None:
            raise ResourceViolation("System-wide available memory measurement is unavailable.")
        if metrics["process_rss_gb"] > rss_budget:
            raise ResourceViolation("Worker RSS exceeded the configured process budget.")
        if metrics["process_footprint_gb"] > footprint_budget:
            raise ResourceViolation("Worker physical footprint exceeded the configured monitored budget.")
        if metrics["system_available_gb"] < MEMORY_RESERVE_GB:
            raise ResourceViolation("System memory reserve fell below the runtime minimum.")
        return metrics

    def _resource_stop(self, exc):
        with self._state_lock:
            self._resource_blocked = True
            if not self.worker.locked_out and self.config.enabled:
                self.state = AIState.ERROR
            self.last_error = str(exc)
        self.worker.emergency_stop()

    def _resource_failure_after_worker_stop(self):
        """Preserve a monitor failure when it concurrently terminates a request."""
        with self._state_lock:
            if not self._resource_blocked:
                return None
            return self.last_error or "AI worker stopped after a resource violation."

    def _monitor_lifetime(self):
        while not self._monitor_stop.wait(self.monitor_interval):
            # A spawned process is still in startup isolation verification. Do not
            # sample it as a loaded inference worker until all checks pass.
            if not self.config.enabled or not self.worker.is_ready:
                continue
            try:
                self._runtime_check()
            except ResourceViolation as exc:
                self._resource_stop(exc)
                # Stay as the single monitor thread until an explicit retry or disable.
                while not self._monitor_stop.wait(self.monitor_interval):
                    if not self._resource_blocked:
                        break

    def _ensure_monitor(self):
        with self._state_lock:
            if self._monitor_thread is not None and self._monitor_thread.is_alive():
                return
            self._monitor_stop.clear()
            self._monitor_thread = threading.Thread(
                target=self._monitor_lifetime,
                name="kitty-ai-resource-monitor",
                daemon=True,
            )
            self._monitor_thread.start()

    def set_enabled(self, enabled):
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be boolean")
        if not enabled:
            self.stop()
            return
        with self._control_lock:
            next_config = AIResourceConfig(**{**self.config.__dict__, "enabled": True}).validate()
            save_config(next_config, self.config_path)
            self.config = next_config
            self._generation += 1
            self._emergency.clear()
            self._resource_blocked = False
            self.worker.resume()  # Does not clear security lockout.
            with self._state_lock:
                self.state = AIState.SECURITY_LOCKOUT if self.worker.locked_out else AIState.STANDBY
            self._monitor_stop.clear()

    def stop(self):
        """Persist disable and terminate independently of request serialization."""
        with self._control_lock:
            self._generation += 1
            self._emergency.set()
            self.config = AIResourceConfig(**{**self.config.__dict__, "enabled": False}).validate()
            with self._state_lock:
                self.state = AIState.SECURITY_LOCKOUT if self.worker.locked_out else AIState.DISABLED
            self._monitor_stop.set()
            self.worker.emergency_stop()
            try:
                save_config(self.config, self.config_path)
            except Exception as exc:
                self.last_error = f"AI disabled in memory, but settings could not be saved: {exc}"

    def unload_worker(self):
        """Unload without disabling AI; terminate off the AppKit thread."""
        self.worker.emergency_stop()
        if self.config.enabled:
            self.worker.resume()
            self._set_state(AIState.STANDBY)
        else:
            self._set_state(AIState.DISABLED)

    def apply_config(self, config):
        """Apply settings atomically; unload first when worker limits change."""
        config.validate()
        if self.hardware_validator is not None:
            self.hardware_validator(config)
        with self._config_serialization_lock:
            def commit_under_worker_lock():
                # Lock order is worker IPC lock -> controller control lock,
                # matching infer_synthetic's admission callback. In particular,
                # never hold _control_lock while waiting for worker IPC.
                with self._control_lock:
                    old_config = self.config
                    old_state = self.state
                    lockout = old_config.security_lockout or self.worker.locked_out
                    # Emergency stop is a separate authority; settings Apply
                    # cannot turn AI back on after it has been issued.
                    enabled = config.enabled and not self._emergency.is_set()
                    committed = AIResourceConfig(**{
                        **config.__dict__,
                        "enabled": enabled,
                        "security_lockout": lockout,
                    }).validate()
                    restart_fields = (
                        "model", "ram_budget_gb", "cpu_threads", "gpu_acceleration",
                        "gpu_offload_layers", "context_tokens", "max_generated_tokens",
                    )
                    cancel_fields = restart_fields + (
                        "enabled", "request_timeout_seconds", "restrict_low_power_mode",
                        "restrict_system_memory_pressure",
                    )
                    needs_cancel = any(
                        getattr(committed, key) != getattr(old_config, key)
                        for key in cancel_fields
                    )
                    old_timeout = self.worker.request_timeout
                    old_idle = self.worker.idle_timeout
                    if needs_cancel:
                        self._generation += 1
                        self.worker.emergency_stop()
                    self.worker.set_runtime_settings_locked(
                        committed.request_timeout_seconds, committed.idle_unload_seconds
                    )
                    try:
                        save_config(committed, self.config_path)
                    except Exception:
                        self.worker.set_runtime_settings_locked(old_timeout, old_idle)
                        if old_config.enabled and needs_cancel and not self.worker.locked_out:
                            self.worker.resume()
                        self.config = old_config
                        with self._state_lock:
                            self.state = old_state
                        raise
                    if committed.enabled:
                        self.worker.resume()
                    self.config = committed
                    self._emergency.clear() if committed.enabled else self._emergency.set()
                    self._resource_blocked = False
                    with self._state_lock:
                        self.state = AIState.SECURITY_LOCKOUT if self.worker.locked_out else (
                            AIState.STANDBY if committed.enabled else AIState.DISABLED
                        )

            if hasattr(self.worker, "run_serialized"):
                return self.worker.run_serialized(commit_under_worker_lock)
            # Test doubles without the worker lifecycle API remain supported.
            return commit_under_worker_lock()

    def apply_config_async(self, config):
        """Apply settings off the AppKit thread with one bounded config task."""
        if not self._config_async_slot.acquire(blocking=False):
            future = Future()
            future.set_exception(RuntimeError("An AI settings update is already in progress."))
            return future
        future = Future()

        def run():
            if not future.set_running_or_notify_cancel():
                self._config_async_slot.release()
                return
            try:
                future.set_result(self.apply_config(config))
            except BaseException as exc:
                future.set_exception(exc)
            finally:
                self._config_async_slot.release()

        try:
            threading.Thread(target=run, name="kitty-ai-config-update", daemon=True).start()
        except BaseException as exc:
            self._config_async_slot.release()
            future.set_exception(exc)
        return future

    def reset_after_security_review(self, reviewed=False):
        if reviewed is not True:
            raise ValueError("Explicit security review is required before resetting worker lockout")
        with self._control_lock:
            reviewed_generation = self._security_generation

        def reset_under_worker_lock():
            with self._control_lock:
                if reviewed_generation != self._security_generation:
                    raise RuntimeError("A new security lockout occurred during review; review it before resetting.")
                previous = self.worker.last_violation
                next_config = AIResourceConfig(**{**self.config.__dict__, "security_lockout": False})
                if hasattr(self.worker, "reset_after_warning_locked"):
                    self.worker.reset_after_warning_locked()
                else:
                    self.worker.reset_after_warning()
                try:
                    save_config(next_config, self.config_path)
                except Exception:
                    self.worker.locked_out = True
                    self.worker.last_violation = previous
                    raise
                self.config = next_config
                with self._state_lock:
                    self.state = AIState.STANDBY if self.config.enabled else AIState.DISABLED

        if hasattr(self.worker, "run_serialized"):
            return self.worker.run_serialized(reset_under_worker_lock)
        return reset_under_worker_lock()

    def record_security_lockout(self, message):
        """Persist lockout from either the controller worker or explicit diagnostics."""
        with self._control_lock:
            self._generation += 1
            next_config = AIResourceConfig(**{**self.config.__dict__, "security_lockout": True})
            self.config = next_config
            self.worker.locked_out = True
            self.worker.last_violation = str(message)
            self._security_generation += 1
            # Stop inference and diagnostics immediately; this does not wait on
            # any worker's IPC lock.
            from .ai_worker import stop_all_workers
            stop_all_workers()
            try:
                save_config(next_config, self.config_path)
            except Exception as exc:
                self.last_error = f"Security lockout is active but could not be persisted: {exc}"
            self._set_state(AIState.SECURITY_LOCKOUT)

    def classify_synthetic_async(self, basename, extension="", snippet=""):
        """Accept at most one background request; no unbounded thread or request queue."""
        if not self._request_slot.acquire(blocking=False):
            future = Future()
            future.set_exception(RuntimeError("An AI request is already in flight."))
            return future
        future = Future()

        def run():
            if not future.set_running_or_notify_cancel():
                self._request_slot.release()
                return
            try:
                future.set_result(self._classify_owned(basename, extension, snippet))
            except BaseException as exc:
                future.set_exception(exc)
            finally:
                self._request_slot.release()

        try:
            threading.Thread(target=run, name="kitty-ai-request", daemon=True).start()
        except BaseException as exc:
            self._request_slot.release()
            future.set_exception(exc)
        return future

    def classify_synthetic(self, basename, extension="", snippet=""):
        if not self._request_slot.acquire(blocking=False):
            raise RuntimeError("An AI request is already in flight.")
        try:
            return self._classify_owned(basename, extension, snippet)
        finally:
            self._request_slot.release()

    def infer_synthetic(self, prompt):
        """Use the locally bundled CPU model on a synthetic prompt only."""
        if not self._request_slot.acquire(blocking=False):
            raise RuntimeError("An AI request is already in flight.")
        try:
            return self._infer_owned(prompt)
        finally:
            self._request_slot.release()

    @property
    def effective_mode(self):
        preset = getattr(self.config, "preset", "Adaptive")
        return preset if preset in ("Adaptive", "Eco", "Balanced", "Performance") else "Adaptive"

    def _infer_owned(self, prompt, *, cpu_threads=None, context_tokens=None,
                     ram_budget_gb=None, profile_name=None, immediate_unload=False,
                     expected_generation=None, cancel_event=None):
        if not isinstance(prompt, str) or not prompt or len(prompt.encode("utf-8")) > 4096:
            raise ValueError("Synthetic prompt must be non-empty and within 4096 UTF-8 bytes.")
        eff_threads = int(self.config.cpu_threads if cpu_threads is None else cpu_threads)
        eff_context = int(self.config.context_tokens if context_tokens is None else context_tokens)
        eff_budget = float(self.config.ram_budget_gb if ram_budget_gb is None else ram_budget_gb)
        with self._control_lock:
            if not self.config.enabled or self._emergency.is_set():
                self._set_state(AIState.DISABLED)
                raise WorkerCancelled("AI is disabled; inference startup refused.")
            if self.worker.locked_out:
                self._set_state(AIState.SECURITY_LOCKOUT)
                raise IsolationError("Worker is locked out pending explicit security review.")
            if self._resource_blocked:
                raise ResourceViolation("AI is stopped after a resource violation; explicitly re-enable it to retry.")
            if (self.config.model != "qwen3-1.7b" or self.config.gpu_acceleration or
                    self.config.gpu_offload_layers != 0):
                raise ValueError("Experimental inference currently requires Qwen3-1.7B in CPU-only mode.")
            generation = self._generation if expected_generation is None else expected_generation
            if generation != self._generation or (cancel_event is not None and cancel_event.is_set()):
                raise WorkerCancelled("AI request was cancelled before startup.")
            # Switching profiles or running adaptive inference must never reuse a
            # previously loaded worker and bypass admission for the new budget.
            need_fresh_worker = (
                profile_name is not None
                and (getattr(self.worker, "is_running", False) or getattr(self.worker, "model_loaded", False))
            )
            self.worker.resume()
            owner_token = object()
            with self._state_lock:
                self._profile_owner_token = owner_token
                self._active_ram_budget_gb = eff_budget
                self._active_rss_budget_gb = None
                self.active_profile_name = profile_name
            self._set_state(AIState.LOADING if (need_fresh_worker or not self.model_loaded) else AIState.PROCESSING)

        try:
            if need_fresh_worker:
                self.worker.close()
                self._release_model_lock()
            with self._control_lock:
                if (generation != self._generation or not self.config.enabled
                        or self._emergency.is_set()
                        or (cancel_event is not None and cancel_event.is_set())):
                    raise WorkerCancelled("AI request was cancelled before startup.")
            self._ensure_monitor()

            def admit_before_load():
                # Called with the worker's request lock held, so an idle timer
                # cannot unload between admission and the model load.
                with self._control_lock:
                    if (generation != self._generation or not self.config.enabled
                            or self._emergency.is_set()
                            or (cancel_event is not None and cancel_event.is_set())):
                        raise WorkerCancelled("AI request was cancelled before model admission.")
                self._preload_admit(effective_budget_gb=eff_budget, effective_context_tokens=eff_context)

            result = self.worker.infer_synthetic(
                prompt,
                cpu_threads=eff_threads,
                context_tokens=eff_context,
                max_generated_tokens=self.config.max_generated_tokens,
                gpu_offload_layers=0,
                defer_idle_unload=True,
                before_model_load=admit_before_load,
            )
            with self._control_lock:
                if (generation != self._generation or not self.config.enabled
                        or self._emergency.is_set()
                        or (cancel_event is not None and cancel_event.is_set())):
                    raise WorkerCancelled("AI request was cancelled.")
            if self._resource_blocked:
                raise ResourceViolation("AI stopped after a runtime resource violation.")
            self.last_runtime_metrics = self._runtime_check(effective_budget_gb=eff_budget)
            with self._control_lock:
                if (generation != self._generation or not self.config.enabled
                        or self._emergency.is_set()
                        or (cancel_event is not None and cancel_event.is_set())):
                    raise WorkerCancelled("AI request was cancelled before result publication.")
            if immediate_unload:
                self.worker.close()
                self._release_model_lock()
                with self._state_lock:
                    if self._profile_owner_token is owner_token:
                        self._profile_owner_token = None
                        self._active_ram_budget_gb = None
                        self._active_rss_budget_gb = None
                        self.active_profile_name = None
                self._set_state(AIState.STANDBY)
            else:
                with self._state_lock:
                    if self._profile_owner_token is owner_token:
                        self._profile_owner_token = None
                self._set_state(AIState.IDLE if self.worker.is_running else AIState.STANDBY)
                # Publish Idle before scheduling a zero-second watchdog. If it
                # unloads immediately, the unload callback can then publish
                # Standby without a later Idle write racing over it.
                self.worker.finish_activity()
            return result
        except WorkerCancelled:
            if self.worker.is_running:
                self.worker.emergency_stop()
            self._release_model_lock()
            with self._state_lock:
                if self._profile_owner_token is owner_token:
                    self._profile_owner_token = None
                    self._active_ram_budget_gb = None
                    self._active_rss_budget_gb = None
                    self.active_profile_name = None
            resource_error = self._resource_failure_after_worker_stop()
            if resource_error is not None:
                raise ResourceViolation(resource_error)
            if self._emergency.is_set() or generation != self._generation:
                if not self.config.enabled or self._emergency.is_set():
                    self._set_state(AIState.DISABLED)
                raise
            raise
        except IsolationError as exc:
            self.last_error = str(exc)
            if self.worker.is_running:
                self.worker.emergency_stop()
            self._release_model_lock()
            with self._state_lock:
                if self._profile_owner_token is owner_token:
                    self._profile_owner_token = None
                    self._active_ram_budget_gb = None
                    self._active_rss_budget_gb = None
                    self.active_profile_name = None
            if self.worker.locked_out:
                self.record_security_lockout(str(exc))
            self._set_state(AIState.SECURITY_LOCKOUT if self.worker.locked_out else AIState.ERROR)
            raise
        except ResourceViolation as exc:
            if generation == self._generation and not self._emergency.is_set():
                self._resource_stop(exc)
            self._release_model_lock()
            with self._state_lock:
                if self._profile_owner_token is owner_token:
                    self._profile_owner_token = None
                    self._active_ram_budget_gb = None
                    self._active_rss_budget_gb = None
                    self.active_profile_name = None
            raise
        except Exception as exc:
            # Never leave a loaded model behind after a failed request. The
            # next attempt must pass admission again and start a fresh worker.
            self.worker.emergency_stop()
            self._release_model_lock()
            with self._state_lock:
                if self._profile_owner_token is owner_token:
                    self._profile_owner_token = None
                    self._active_ram_budget_gb = None
                    self._active_rss_budget_gb = None
                    self.active_profile_name = None
            if self._emergency.is_set() or generation != self._generation:
                if not self.config.enabled or self._emergency.is_set():
                    self._set_state(AIState.DISABLED)
                raise WorkerCancelled("AI request was cancelled.") from exc
            self.last_error = str(exc)
            self._set_state(AIState.ERROR)
            raise

    def infer_synthetic_adaptive(self, prompt, *, mode=None, retry_policy=None,
                                 cancel_event=None, host_cpu_count=None, sleep_fn=None,
                                 expected_generation=None):
        """Select a benchmark-verified profile within manual caps and retry on low memory only.

        Uses request-scoped effective settings (never overwrites self.config),
        steps up context if the actual tokenizer reports prompt overflow,
        unloads immediately after completion, and never retries security or
        runtime violations.
        """
        if not self._request_slot.acquire(blocking=False):
            raise RuntimeError("An AI request is already in flight.")
        try:
            return self._infer_adaptive_owned(
                prompt, mode=self.effective_mode if mode is None else mode,
                retry_policy=retry_policy, cancel_event=cancel_event,
                host_cpu_count=host_cpu_count, sleep_fn=sleep_fn,
                expected_generation=expected_generation,
            )
        finally:
            self._request_slot.release()

    def _infer_adaptive_owned(self, prompt, *, mode=None, retry_policy=None,
                              cancel_event=None, host_cpu_count=None, sleep_fn=None,
                              expected_generation=None):
        import os
        import time
        from .adaptive_resources import AdaptiveRetryPolicy, estimate_prompt_tokens, select_adaptive_profile

        with self._control_lock:
            if not self.config.enabled or self._emergency.is_set():
                self._set_state(AIState.DISABLED)
                raise WorkerCancelled("AI is disabled; inference startup refused.")
            if self.worker.locked_out:
                self._set_state(AIState.SECURITY_LOCKOUT)
                raise IsolationError("Worker is locked out pending explicit security review.")
            generation = self._generation if expected_generation is None else expected_generation
            if generation != self._generation or (cancel_event is not None and cancel_event.is_set()):
                raise WorkerCancelled("AI request was cancelled before startup.")

        mode = self.effective_mode if mode is None else mode
        policy = retry_policy or AdaptiveRetryPolicy()
        cpus = host_cpu_count if host_cpu_count is not None else max(1, os.cpu_count() or 1)
        prompt_tokens = estimate_prompt_tokens(prompt)
        sleeper = sleep_fn or time.sleep
        max_ctx = int(self.config.context_tokens)

        def _read_avail():
            metrics = self._sample()
            return metrics["system_available_gb"]

        avail = _read_avail()
        if avail is None:
            raise ResourceViolation("System-wide available memory measurement is unavailable.")

        min_ctx = 0
        while True:
            profile = select_adaptive_profile(
                mode=mode,
                max_ram_budget_gb=self.config.ram_budget_gb,
                max_cpu_threads=self.config.cpu_threads,
                max_context_tokens=max_ctx,
                min_context_tokens=min_ctx,
                system_available_gb=avail,
                prompt_tokens=prompt_tokens,
                max_generated_tokens=self.config.max_generated_tokens,
                host_cpu_count=cpus,
                reserve_gb=MEMORY_RESERVE_GB,
            )
            if profile is None:
                required_profile = select_adaptive_profile(
                    mode=mode,
                    max_ram_budget_gb=self.config.ram_budget_gb,
                    max_cpu_threads=self.config.cpu_threads,
                    max_context_tokens=max_ctx,
                    min_context_tokens=min_ctx,
                    system_available_gb=self.config.ram_budget_gb + MEMORY_RESERVE_GB,
                    prompt_tokens=prompt_tokens,
                    max_generated_tokens=self.config.max_generated_tokens,
                    host_cpu_count=cpus,
                    reserve_gb=MEMORY_RESERVE_GB,
                )
                if required_profile is None:
                    raise ResourceViolation("No verified resource profile fits manual RAM/CPU/context limits.")
                self._set_state(AIState.WAITING_FOR_RESOURCES)
                ready, _attempts = policy.wait_for_stable_memory(
                    _read_avail,
                    required_profile.ram_budget_gb + MEMORY_RESERVE_GB,
                    cancel_event=cancel_event or self._emergency,
                    sleep_fn=sleeper,
                )
                with self._control_lock:
                    if (generation != self._generation or not self.config.enabled
                            or self._emergency.is_set()
                            or (cancel_event is not None and cancel_event.is_set())):
                        self._set_state(AIState.STANDBY if self.config.enabled and not self._emergency.is_set() else AIState.DISABLED)
                        raise WorkerCancelled("Deferred inference cancelled while waiting for resources.")
                if not ready:
                    self._set_state(AIState.STANDBY)
                    raise ResourceViolation("Insufficient available memory after bounded adaptive wait.")
                profile = required_profile

            with self._control_lock:
                if (generation != self._generation or not self.config.enabled
                        or self._emergency.is_set()
                        or (cancel_event is not None and cancel_event.is_set())):
                    self._set_state(AIState.STANDBY if self.config.enabled and not self._emergency.is_set() else AIState.DISABLED)
                    raise WorkerCancelled("Inference invalidated before worker startup.")

            try:
                result = self._infer_owned(
                    prompt,
                    cpu_threads=profile.cpu_threads,
                    context_tokens=profile.context_tokens,
                    ram_budget_gb=profile.ram_budget_gb,
                    profile_name=profile.name,
                    immediate_unload=True,
                    expected_generation=generation,
                    cancel_event=cancel_event,
                )
                with self._control_lock:
                    if (generation != self._generation or not self.config.enabled
                            or self._emergency.is_set()
                            or (cancel_event is not None and cancel_event.is_set())):
                        raise WorkerCancelled("AI request was cancelled before result publication.")
                return {"profile": profile.name, "mode": mode, "result": result}
            except RuntimeError as exc:
                # Step up ONLY on actual tokenizer context overflow; never truncate.
                if (type(exc) is RuntimeError
                        and "Prompt exceeds configured context" in str(exc)
                        and profile.context_tokens < max_ctx):
                    min_ctx = profile.context_tokens + 1
                    avail = _read_avail()
                    continue
                raise

    def infer_adaptive_conversation(self, session, user_text, state, *,
                                    retry_policy=None, cancel_event=None,
                                    host_cpu_count=None, sleep_fn=None,
                                    expected_generation=None):
        """Adaptive physical-footprint conversation inference with separate RSS ceiling.

        Preserves the full 1.5 GiB system reserve, fails closed when memory or
        memory-pressure validation is unavailable, trims only older conversation
        history (never system instructions or current user message), and unloads
        immediately after completion.
        """
        if not self._request_slot.acquire(blocking=False):
            raise RuntimeError("An AI request is already in flight.")
        try:
            return self._infer_adaptive_conversation_owned(
                session, user_text, state,
                retry_policy=retry_policy, cancel_event=cancel_event,
                host_cpu_count=host_cpu_count, sleep_fn=sleep_fn,
                expected_generation=expected_generation,
            )
        finally:
            self._request_slot.release()

    def _infer_adaptive_conversation_owned(self, session, user_text, state, *,
                                           retry_policy=None, cancel_event=None,
                                           host_cpu_count=None, sleep_fn=None,
                                           expected_generation=None):
        import os
        import time
        from .adaptive_resources import (
            AdaptiveRetryPolicy, estimate_prompt_tokens, select_adaptive_footprint_profile,
        )

        with self._control_lock:
            if not self.config.enabled or self._emergency.is_set():
                self._set_state(AIState.DISABLED)
                raise WorkerCancelled("AI is disabled; inference startup refused.")
            if self.worker.locked_out:
                self._set_state(AIState.SECURITY_LOCKOUT)
                raise IsolationError("Worker is locked out pending explicit security review.")
            if self._resource_blocked:
                raise ResourceViolation("AI is stopped after a resource violation; explicitly re-enable it to retry.")
            if (self.config.model != "qwen3-1.7b" or self.config.gpu_acceleration or
                    self.config.gpu_offload_layers != 0):
                raise ValueError("Experimental inference currently requires Qwen3-1.7B in CPU-only mode.")
            generation = self._generation if expected_generation is None else expected_generation
            if generation != self._generation or (cancel_event is not None and cancel_event.is_set()):
                raise WorkerCancelled("AI request was cancelled before startup.")

        # Verify memory pressure & low power restrictions before footprint admission.
        self._check_restrictions()
        policy = retry_policy or AdaptiveRetryPolicy()
        cpus = host_cpu_count if host_cpu_count is not None else max(1, os.cpu_count() or 1)
        sleeper = sleep_fn or time.sleep
        max_ctx = int(self.config.context_tokens)
        max_ram_gb = float(self.config.ram_budget_gb)
        # Calculate complete base prompt tokens including SYSTEM_PROMPT, formatted state, and user message.
        from .conversation import ConversationSession
        empty_sess = ConversationSession()
        base_only_prompt = empty_sess.build_adaptive_prompt(user_text, state, max_prompt_tokens=max_ctx)
        base_only_tokens = estimate_prompt_tokens(base_only_prompt)
        min_reply_tokens = min(int(self.config.max_generated_tokens), 128)

        def _read_avail():
            metrics = self._sample()
            return metrics["system_available_gb"]

        avail = _read_avail()
        if avail is None:
            raise ResourceViolation("System-wide available memory measurement is unavailable.")

        # Respect configured manual CPU thread and RAM caps as hard maximums.
        max_threads = min(int(self.config.cpu_threads), 2)
        profile = select_adaptive_footprint_profile(
            max_ram_budget_gb=max_ram_gb,
            max_cpu_threads=max_threads,
            max_context_tokens=max_ctx,
            system_available_gb=avail,
            prompt_tokens=base_only_tokens,
            max_generated_tokens=min_reply_tokens,
            host_cpu_count=cpus,
            reserve_gb=MEMORY_RESERVE_GB,
        )
        if profile is None:
            self._set_state(AIState.WAITING_FOR_RESOURCES)
            ready, _ = policy.wait_for_stable_memory(
                _read_avail,
                1.5 + MEMORY_RESERVE_GB,
                cancel_event=cancel_event or self._emergency,
                sleep_fn=sleeper,
            )
            with self._control_lock:
                if (generation != self._generation or not self.config.enabled
                        or self._emergency.is_set()
                        or (cancel_event is not None and cancel_event.is_set())):
                    self._set_state(AIState.STANDBY if self.config.enabled and not self._emergency.is_set() else AIState.DISABLED)
                    raise WorkerCancelled("Deferred conversation cancelled while waiting for resources.")
            if not ready:
                self._set_state(AIState.STANDBY)
                raise ResourceViolation("Insufficient available memory after bounded adaptive wait.")
            avail = _read_avail()
            profile = select_adaptive_footprint_profile(
                max_ram_budget_gb=max_ram_gb,
                max_cpu_threads=max_threads,
                max_context_tokens=max_ctx,
                system_available_gb=avail,
                prompt_tokens=base_only_tokens,
                max_generated_tokens=min_reply_tokens,
                host_cpu_count=cpus,
                reserve_gb=MEMORY_RESERVE_GB,
            )
            if profile is None:
                raise ResourceViolation("Insufficient available memory for safe conversation profile.")

        # Fit history cleanly inside the selected profile's context minus response allowance.
        eff_max_gen = min(int(self.config.max_generated_tokens), max(96, profile.context_tokens - base_only_tokens))
        fitted_prompt = session.build_adaptive_prompt(
            user_text, state, max_prompt_tokens=max(base_only_tokens, profile.context_tokens - eff_max_gen)
        )
        with self._control_lock:
            if (generation != self._generation or not self.config.enabled
                    or self._emergency.is_set()
                    or (cancel_event is not None and cancel_event.is_set())):
                raise WorkerCancelled("Inference cancelled before worker startup.")
            if self._resource_blocked:
                raise ResourceViolation("AI is stopped after a resource violation; explicitly re-enable it to retry.")
            need_fresh_worker = (
                getattr(self.worker, "is_running", False)
                or getattr(self.worker, "model_loaded", False)
            )
            self.worker.resume()
            owner_token = object()
            with self._state_lock:
                self._profile_owner_token = owner_token
                self._active_rss_budget_gb = profile.effective_rss_budget_gb
                self._active_ram_budget_gb = profile.ram_budget_gb
                self.active_profile_name = profile.name
        try:
            if need_fresh_worker:
                self.worker.close()
                self._release_model_lock()
            with self._control_lock:
                if (generation != self._generation or not self.config.enabled
                        or self._emergency.is_set()
                        or (cancel_event is not None and cancel_event.is_set())):
                    raise WorkerCancelled("Inference cancelled before worker startup.")
            self._set_state(AIState.LOADING)
            self._ensure_monitor()

            def admit_before_load():
                with self._control_lock:
                    if (generation != self._generation or not self.config.enabled
                            or self._emergency.is_set()
                            or (cancel_event is not None and cancel_event.is_set())):
                        raise WorkerCancelled("Inference cancelled before model admission.")
                self._preload_admit(
                    effective_budget_gb=profile.ram_budget_gb,
                    effective_context_tokens=profile.context_tokens,
                )

            self._set_state(AIState.PROCESSING)
            try:
                result = self.worker.infer_synthetic(
                    fitted_prompt,
                    cpu_threads=profile.cpu_threads,
                    context_tokens=profile.context_tokens,
                    max_generated_tokens=eff_max_gen,
                    gpu_offload_layers=0,
                    defer_idle_unload=True,
                    before_model_load=admit_before_load,
                )
            except BaseException as exc:
                res_err = self._resource_failure_after_worker_stop()
                if res_err and not isinstance(exc, (IsolationError, ResourceViolation)):
                    raise ResourceViolation(res_err) from exc
                raise
            with self._control_lock:
                if (generation != self._generation or not self.config.enabled
                        or self._emergency.is_set()
                        or (cancel_event is not None and cancel_event.is_set())):
                    raise WorkerCancelled("Inference cancelled before result publication.")
            if self._resource_blocked:
                raise ResourceViolation("AI stopped after a runtime resource violation.")
            self.last_runtime_metrics = self._runtime_check(
                effective_budget_gb=profile.ram_budget_gb,
                effective_rss_budget_gb=profile.effective_rss_budget_gb,
            )
            with self._control_lock:
                if (generation != self._generation or not self.config.enabled
                        or self._emergency.is_set()
                        or (cancel_event is not None and cancel_event.is_set())):
                    raise WorkerCancelled("Inference cancelled before result publication.")
            return {
                "result": result,
                "profile": profile.name,
                "context_tokens": profile.context_tokens,
                "cpu_threads": profile.cpu_threads,
                "footprint_budget_gb": profile.ram_budget_gb,
                "rss_budget_gb": profile.effective_rss_budget_gb,
                "max_generated_tokens": eff_max_gen,
            }
        except WorkerCancelled:
            if self.worker.is_running:
                self.worker.emergency_stop()
            resource_error = self._resource_failure_after_worker_stop()
            if resource_error is not None:
                raise ResourceViolation(resource_error)
            if self._emergency.is_set() or generation != self._generation:
                if not self.config.enabled or self._emergency.is_set():
                    self._set_state(AIState.DISABLED)
            raise
        except ResourceViolation as exc:
            if generation == self._generation and not self._emergency.is_set():
                self._resource_stop(exc)
            raise
        except IsolationError as exc:
            self.last_error = str(exc)
            if self.worker.is_running:
                self.worker.emergency_stop()
            self.record_security_lockout(str(exc))
            raise
        except Exception as exc:
            self.worker.emergency_stop()
            if self._emergency.is_set() or generation != self._generation:
                if not self.config.enabled or self._emergency.is_set():
                    self._set_state(AIState.DISABLED)
                raise WorkerCancelled("AI request was cancelled.") from exc
            self.last_error = str(exc)
            self._set_state(AIState.ERROR)
            raise
        finally:
            try:
                self.worker.close()
            finally:
                self._release_model_lock()
                with self._state_lock:
                    if self._profile_owner_token is owner_token:
                        self._profile_owner_token = None
                        self._active_rss_budget_gb = None
                        self._active_ram_budget_gb = None
                        self.active_profile_name = None
                    if (not self.worker.locked_out and not self._resource_blocked
                            and self.config.enabled and not self._emergency.is_set()):
                        self.state = AIState.STANDBY

    def infer_adaptive_conversation_async(self, session, user_text, state, *,
                                          retry_policy=None, cancel_event=None):
        """Run adaptive physical-footprint conversation off the AppKit thread."""
        if not self._request_slot.acquire(blocking=False):
            future = Future()
            future.set_exception(RuntimeError("An AI request is already in flight."))
            return future
        with self._control_lock:
            submitted_generation = self._generation
        future = Future()

        def run():
            if not future.set_running_or_notify_cancel():
                self._request_slot.release()
                return
            try:
                outcome = self._infer_adaptive_conversation_owned(
                    session, user_text, state,
                    retry_policy=retry_policy, cancel_event=cancel_event,
                    expected_generation=submitted_generation,
                )
                future.set_result(outcome)
            except BaseException as exc:
                future.set_exception(exc)
            finally:
                self._request_slot.release()

        try:
            threading.Thread(target=run, name="kitty-ai-adaptive-chat", daemon=True).start()
        except BaseException as exc:
            self._request_slot.release()
            future.set_exception(exc)
        return future

    def infer_synthetic_adaptive_async(self, prompt, *, mode=None, retry_policy=None,
                                       cancel_event=None):
        """Run adaptive inference off the UI thread with one bounded request slot."""
        if not self._request_slot.acquire(blocking=False):
            future = Future()
            future.set_exception(RuntimeError("An AI request is already in flight."))
            return future
        with self._control_lock:
            submitted_generation = self._generation
        selected_mode = self.effective_mode if mode is None else mode
        future = Future()

        def run():
            if not future.set_running_or_notify_cancel():
                self._request_slot.release()
                return
            try:
                outcome = self._infer_adaptive_owned(
                    prompt, mode=selected_mode, retry_policy=retry_policy,
                    cancel_event=cancel_event, expected_generation=submitted_generation,
                )
                with self._control_lock:
                    if (submitted_generation != self._generation or not self.config.enabled
                            or self._emergency.is_set()
                            or (cancel_event is not None and cancel_event.is_set())):
                        raise WorkerCancelled("AI request was cancelled before result publication.")
                future.set_result(outcome)
            except BaseException as exc:
                future.set_exception(exc)
            finally:
                self._request_slot.release()

        try:
            threading.Thread(target=run, name="kitty-ai-adaptive-request", daemon=True).start()
        except BaseException as exc:
            self._request_slot.release()
            future.set_exception(exc)
        return future

    def infer_synthetic_async(self, prompt):
        """Run the explicit synthetic test prompt away from the AppKit thread."""
        if not self._request_slot.acquire(blocking=False):
            future = Future()
            future.set_exception(RuntimeError("An AI request is already in flight."))
            return future
        future = Future()

        def run():
            if not future.set_running_or_notify_cancel():
                self._request_slot.release()
                return
            try:
                future.set_result(self._infer_owned(prompt))
            except BaseException as exc:
                future.set_exception(exc)
            finally:
                self._request_slot.release()

        try:
            threading.Thread(target=run, name="kitty-ai-synthetic-test", daemon=True).start()
        except BaseException as exc:
            self._request_slot.release()
            future.set_exception(exc)
        return future

    def cancel_active_request(self):
        """Cancel the current inference without disabling AI or clearing lockout."""
        with self._control_lock:
            self._generation += 1
            self.worker.emergency_stop()
            if self.config.enabled and not self.worker.locked_out:
                self.worker.resume()
                self._set_state(AIState.STANDBY)
            else:
                self._set_state(AIState.SECURITY_LOCKOUT if self.worker.locked_out else AIState.DISABLED)

    def _classify_owned(self, basename, extension, snippet):
        with self._control_lock:
            if not self.config.enabled or self._emergency.is_set():
                self._set_state(AIState.DISABLED)
                raise WorkerCancelled("AI is disabled; inference startup refused.")
            if self.worker.locked_out:
                self._set_state(AIState.SECURITY_LOCKOUT)
                raise IsolationError("Worker is locked out pending explicit security review.")
            if self._resource_blocked:
                self._set_state(AIState.ERROR)
                raise ResourceViolation("AI is stopped after a resource violation; explicitly re-enable it to retry.")
            generation = self._generation
            self.worker.resume()
            self._set_state(AIState.LOADING if not self.worker.is_running else AIState.PROCESSING)

        try:
            if not self.worker.is_running:
                self._preload_admit()
            with self._control_lock:
                if generation != self._generation or not self.config.enabled or self._emergency.is_set():
                    raise WorkerCancelled("AI request was cancelled before startup.")
            self._set_state(AIState.PROCESSING)
            self._ensure_monitor()
            result = self.worker.classify_synthetic(
                basename, extension, snippet, defer_idle_unload=True
            )
            if generation != self._generation or self._emergency.is_set():
                raise WorkerCancelled("AI request was cancelled.")
            if self._resource_blocked:
                raise ResourceViolation("AI stopped after a runtime resource violation.")
            # Runtime check is intentionally distinct from the pre-load allocation test.
            self._runtime_check()
            self.worker.finish_activity()
            self._set_state(AIState.IDLE if self.worker.is_running else AIState.STANDBY)
            return result
        except WorkerCancelled:
            resource_error = self._resource_failure_after_worker_stop()
            if resource_error is not None:
                raise ResourceViolation(resource_error)
            if self._emergency.is_set() or generation != self._generation:
                if not self.config.enabled or self._emergency.is_set():
                    self._set_state(AIState.DISABLED)
                raise
            raise
        except IsolationError as exc:
            self.last_error = str(exc)
            if self.worker.locked_out:
                self.record_security_lockout(str(exc))
            self._set_state(AIState.SECURITY_LOCKOUT if self.worker.locked_out else AIState.ERROR)
            raise
        except ResourceViolation as exc:
            if generation == self._generation and not self._emergency.is_set():
                self._resource_stop(exc)
            raise
        except Exception as exc:
            if self._emergency.is_set() or generation != self._generation:
                if not self.config.enabled or self._emergency.is_set():
                    self._set_state(AIState.DISABLED)
                raise WorkerCancelled("AI request was cancelled.") from exc
            self.last_error = str(exc)
            self._set_state(AIState.ERROR)
            raise
