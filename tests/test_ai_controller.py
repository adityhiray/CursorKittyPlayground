import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import textwrap
import threading
import time
import unittest

from kitty.ai_config import AIResourceConfig, load_config, save_config
from kitty.ai_controller import AIResourceController, AIState, ResourceViolation
from kitty.ai_worker import EXPECTED_CHECKS, IsolationError, SandboxedWorkerClient, WorkerCancelled, WorkerTimeout
from kitty.physics import Pet, Platform


def make_worker(directory, delay=0):
    script = Path(directory) / "worker.py"
    script.write_text(f"#!{sys.executable}\n" + textwrap.dedent(f'''\
        import json, sys, time
        denied = {{k:"DENIED" for k in ("tcp4_out","udp4_out","tcp6_out","udp6_out","tcp4_listen","udp4_bind","tcp6_listen","udp6_bind","outside_read","outside_write")}}
        for line in sys.stdin:
            req=json.loads(line)
            if req["op"] == "self_check":
                result={{"id":req["id"],"ok":True,"sandbox_enforced":True,"checks":denied}}
            elif req["op"] == "classify":
                time.sleep({delay})
                result={{"id":req["id"],"ok":True,"proposed_basename":req["basename"],"destination":"Documents","reason":"synthetic"}}
            elif req["op"] == "infer":
                time.sleep({delay})
                result={{"id":req["id"],"ok":True,"model_loaded":True,"text":"synthetic reply",
                        "load_time_ms":1,"inference_time_ms":1,"prompt_tokens":2,
                        "generated_tokens":2,"tokens_per_second":2,"cpu_percent":20}}
            else:
                result={{"id":req["id"],"ok":True,"pong":True}}
            print(json.dumps(result), flush=True)
    '''), encoding="utf-8")
    os.chmod(script, stat.S_IRWXU)
    return script


class AIConfigTests(unittest.TestCase):
    def test_default_disabled_and_atomic_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nested" / "settings.json"
            config = load_config(path)
            self.assertFalse(config.enabled)
            save_config(config, path)
            self.assertEqual(load_config(path), config)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_validation_rejects_bad_values(self):
        with self.assertRaises(ValueError):
            AIResourceConfig(ram_budget_gb=0).validate()
        with self.assertRaises(ValueError):
            AIResourceConfig(context_tokens=128).validate()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "settings.json"
            path.write_text('{"enabled": true, "unexpected": 1}')
            with self.assertRaises(ValueError):
                load_config(path)

    def test_strict_integer_and_nonfinite_validation(self):
        for field in ("cpu_threads", "gpu_offload_layers", "context_tokens", "max_generated_tokens"):
            for value in (True, 2.0, "2"):
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    AIResourceConfig(**{field: value}).validate()
        for value in (float("nan"), float("inf"), "not-a-number"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                AIResourceConfig(ram_budget_gb=value).validate()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "settings.json"
            path.write_text('{"ram_budget_gb": NaN}')
            with self.assertRaises(ValueError):
                load_config(path)

    def test_preset_overrides_and_gpu_modes(self):
        cfg = AIResourceConfig.from_preset("Eco", cpu_threads=3, idle_unload_seconds=1)
        self.assertEqual((cfg.model, cfg.cpu_threads, cfg.idle_unload_seconds), ("qwen3-1.7b", 3, 1))
        self.assertEqual(AIResourceConfig.cpu_only().gpu_offload_layers, 0)
        self.assertEqual(AIResourceConfig.full_metal().gpu_offload_layers, -1)
        self.assertEqual(AIResourceConfig.partial_metal(4).gpu_offload_layers, 4)
        with self.assertRaises(ValueError):
            AIResourceConfig.full_metal().validate_hardware(metal_available=False)
        with self.assertRaises(ValueError):
            AIResourceConfig.partial_metal(40).validate_hardware(metal_available=True)
        self.assertFalse(AIResourceConfig.from_preset("Eco").gpu_acceleration)

    def test_operating_presets(self):
        adaptive = AIResourceConfig.from_preset("Adaptive")
        eco = AIResourceConfig.from_preset("Eco")
        balanced = AIResourceConfig.from_preset("Balanced")
        performance = AIResourceConfig.from_preset("Performance")
        self.assertEqual(AIResourceConfig().preset, "Adaptive")
        self.assertEqual(AIResourceConfig().cpu_threads, 2)
        self.assertEqual((adaptive.model, adaptive.ram_budget_gb, adaptive.cpu_threads, adaptive.context_tokens, adaptive.idle_unload_seconds, adaptive.gpu_acceleration, adaptive.gpu_offload_layers),
                         ("qwen3-1.7b", 3.0, 2, 4096, 0, False, 0))
        self.assertEqual((eco.model, eco.ram_budget_gb, eco.cpu_threads, eco.context_tokens, eco.idle_unload_seconds, eco.gpu_acceleration, eco.gpu_offload_layers),
                         ("qwen3-1.7b", 2.5, 1, 1024, 0, False, 0))
        self.assertEqual((balanced.model, balanced.ram_budget_gb, balanced.cpu_threads, balanced.context_tokens, balanced.idle_unload_seconds, balanced.gpu_acceleration, balanced.gpu_offload_layers),
                         ("qwen3-1.7b", 2.5, 2, 2048, 0, False, 0))
        self.assertEqual((performance.model, performance.ram_budget_gb, performance.cpu_threads, performance.context_tokens, performance.idle_unload_seconds, performance.gpu_acceleration, performance.gpu_offload_layers),
                         ("qwen3-1.7b", 3.0, 4, 4096, 0, False, 0))


class AIControllerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def controller(self, enabled=True, delay=0, idle=30, available=16, rss=0, monitor_interval=0.25):
        worker = SandboxedWorkerClient(bundle=make_worker(self.tmp.name, delay),
                                       request_timeout=1, idle_timeout=idle,
                                       verify_fn=lambda p: p)
        self.addCleanup(worker.close)
        cfg = AIResourceConfig(enabled=enabled, idle_unload_seconds=idle)
        return AIResourceController(cfg, worker, config_path=Path(self.tmp.name) / "settings.json",
                                    measure_resources=lambda: {"system_available_gb": available, "process_rss_gb": rss, "process_footprint_gb": rss},
                                    monitor_interval=monitor_interval)

    def test_disabled_refuses_inference_startup(self):
        controller = self.controller(enabled=False)
        with self.assertRaises(RuntimeError):
            controller.classify_synthetic("note.txt")
        self.assertFalse(controller.worker.is_running)
        self.assertEqual(controller.state, AIState.DISABLED)

    def test_shutdown_and_security_lockout_invalidate_pending_ui_actions(self):
        controller = self.controller(enabled=True)
        started = controller.lifecycle_generation
        controller.stop()
        self.assertGreater(controller.lifecycle_generation, started)
        stopped = controller.lifecycle_generation
        controller.record_security_lockout("synthetic privacy boundary failure")
        self.assertGreater(controller.lifecycle_generation, stopped)
        self.assertFalse(controller.config.enabled)
        self.assertTrue(controller.worker.locked_out)

    def test_desktop_pet_physics_runs_with_ai_disabled(self):
        controller = self.controller(enabled=False)
        pet = Pet(100, 100)
        pet.step(1 / 60, [Platform("floor", 0, 800, 600)], (0, 0, 800, 600), (0, 0), mode="pause")
        self.assertGreater(pet.y, 100)
        self.assertEqual(controller.state, AIState.DISABLED)

    def test_memory_admission_rejects_and_stops_worker(self):
        # Default Adaptive config has 3.0 GiB cap + 1.5 GiB reserve = 4.5 GiB required.
        controller = self.controller(available=4.0)
        with self.assertRaises(ResourceViolation):
            controller.classify_synthetic("note.txt")
        self.assertFalse(controller.worker.is_running)

    def test_other_active_model_worker_blocks_simultaneous_load(self):
        worker = SandboxedWorkerClient(bundle=make_worker(self.tmp.name), verify_fn=lambda p: p)
        self.addCleanup(worker.close)
        controller = AIResourceController(
            AIResourceConfig(enabled=True), worker,
            measure_resources=lambda: {"system_available_gb": 16, "process_rss_gb": 0, "process_footprint_gb": 0},
            other_model_active=lambda _pid=None: True,
        )
        with self.assertRaisesRegex(ResourceViolation, "Another CursorKitty local model worker"):
            controller.classify_synthetic("note.txt")
        self.assertFalse(worker.is_running)

    def test_model_lock_fails_closed_on_first_launch_and_unavailable_lock(self):
        from kitty.ai_macos import NativeMacResourceSampler
        sampler = NativeMacResourceSampler()
        self.addCleanup(sampler.release_model_lock)

        # First launch: parent directory does not exist yet -> MUST fail closed.
        missing_dir_lock = Path(self.tmp.name) / "nonexistent-container" / "model-load.lock"
        self.assertFalse(sampler.try_acquire_model_lock(missing_dir_lock))
        self.assertFalse(sampler.model_lock_held)

        # Symlink target -> MUST fail closed (O_NOFOLLOW / regular-file guard).
        real_file = Path(self.tmp.name) / "real.lock"
        real_file.write_text("", encoding="utf-8")
        symlink_lock = Path(self.tmp.name) / "symlink.lock"
        symlink_lock.symlink_to(real_file)
        self.assertFalse(sampler.try_acquire_model_lock(symlink_lock))
        self.assertFalse(sampler.model_lock_held)

        # Directory at lock path -> MUST fail closed.
        dir_lock = Path(self.tmp.name) / "dir.lock"
        dir_lock.mkdir()
        self.assertFalse(sampler.try_acquire_model_lock(dir_lock))
        self.assertFalse(sampler.model_lock_held)

        # Inaccessible lock file / open error or flock error -> MUST fail closed.
        from unittest.mock import patch
        good_lock = Path(self.tmp.name) / "good.lock"
        with patch("kitty.ai_macos.os.open", side_effect=PermissionError("denied")):
            self.assertFalse(sampler.try_acquire_model_lock(good_lock))
        with patch("kitty.ai_macos.fcntl.flock", side_effect=OSError("flock failed")):
            self.assertFalse(sampler.try_acquire_model_lock(good_lock))
        self.assertFalse(sampler.model_lock_held)

        # Controller must refuse admission when try_acquire_model_lock fails or raises.
        worker = SandboxedWorkerClient(bundle=make_worker(self.tmp.name), verify_fn=lambda p: p)
        self.addCleanup(worker.close)
        class UnavailableLockMeasure:
            def __call__(self):
                return {"system_available_gb": 16, "process_rss_gb": 0, "process_footprint_gb": 0}
            def try_acquire_model_lock(self):
                return False
            def release_model_lock(self):
                pass
        controller = AIResourceController(
            AIResourceConfig(enabled=True), worker, measure_resources=UnavailableLockMeasure(),
        )
        with self.assertRaisesRegex(ResourceViolation, "Shared model-load lock is unavailable"):
            controller.classify_synthetic("note.txt")
        self.assertFalse(worker.is_running)

        class RaisingLockMeasure(UnavailableLockMeasure):
            def try_acquire_model_lock(self):
                raise OSError("container inaccessible")
        controller2 = AIResourceController(
            AIResourceConfig(enabled=True), worker, measure_resources=RaisingLockMeasure(),
        )
        with self.assertRaisesRegex(ResourceViolation, "Shared model-load lock failed"):
            controller2.classify_synthetic("note.txt")
        self.assertFalse(worker.is_running)

    def test_simultaneous_requests_and_lock_exclusion(self):
        from kitty.ai_macos import NativeMacResourceSampler
        lock_path = Path(self.tmp.name) / "shared.lock"
        first_sampler = NativeMacResourceSampler()
        second_sampler = NativeMacResourceSampler()
        self.addCleanup(first_sampler.release_model_lock)
        self.addCleanup(second_sampler.release_model_lock)
        self.assertTrue(first_sampler.try_acquire_model_lock(lock_path))
        self.assertFalse(second_sampler.try_acquire_model_lock(lock_path))
        first_sampler.release_model_lock()
        self.assertTrue(second_sampler.try_acquire_model_lock(lock_path))

        # Controller rejects concurrent requests without queueing.
        controller = self.controller(delay=0.4)
        f1 = controller.classify_synthetic_async("note.txt")
        f2 = controller.classify_synthetic_async("note2.txt")
        with self.assertRaisesRegex(RuntimeError, "already in flight"):
            f2.result(timeout=1)
        self.assertEqual(f1.result(timeout=3).destination, "Documents")

    def test_lock_released_only_after_confirmed_worker_termination(self):
        released_events = []
        class TrackingMeasure:
            def __init__(self, lock_file):
                from kitty.ai_macos import NativeMacResourceSampler
                self._sampler = NativeMacResourceSampler()
                self._lock_file = lock_file
            def __call__(self):
                return {"system_available_gb": 16, "process_rss_gb": 0, "process_footprint_gb": 0}
            def try_acquire_model_lock(self):
                return self._sampler.try_acquire_model_lock(self._lock_file)
            def release_model_lock(self):
                released_events.append(worker.has_live_process)
                self._sampler.release_model_lock()
            @property
            def lock_held(self):
                return self._sampler.model_lock_held

        lock_path = Path(self.tmp.name) / "term.lock"
        worker = SandboxedWorkerClient(
            bundle=make_worker(self.tmp.name, delay=5), request_timeout=5, verify_fn=lambda p: p,
        )
        self.addCleanup(worker.close)
        measure = TrackingMeasure(lock_path)
        controller = AIResourceController(
            AIResourceConfig(enabled=True), worker, measure_resources=measure,
        )
        future = controller.classify_synthetic_async("note.txt")
        deadline = time.monotonic() + 2
        while not worker.is_ready and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(worker.is_ready)
        self.assertTrue(measure.lock_held)

        # Manual release attempt while worker is alive MUST NOT release the lock.
        controller._release_model_lock()
        self.assertTrue(measure.lock_held)

        # Interrupt worker via emergency stop; lock must only release after worker exit.
        controller.stop()
        with self.assertRaises(RuntimeError):
            future.result(timeout=3)
        deadline = time.monotonic() + 3
        while measure.lock_held and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertFalse(worker.has_live_process)
        self.assertFalse(measure.lock_held)
        self.assertTrue(released_events)
        self.assertTrue(all(was_alive is False for was_alive in released_events))

    def test_interrupted_worker_keeps_lock_if_exit_not_confirmed(self):
        from unittest.mock import patch
        worker = SandboxedWorkerClient(bundle=make_worker(self.tmp.name, delay=5), verify_fn=lambda p: p)
        self.addCleanup(worker.close)
        released = []
        class StubMeasure:
            def __call__(self):
                return {"system_available_gb": 16, "process_rss_gb": 0, "process_footprint_gb": 0}
            def try_acquire_model_lock(self):
                return True
            def release_model_lock(self):
                released.append(True)
        controller = AIResourceController(AIResourceConfig(enabled=True), worker, measure_resources=StubMeasure())
        unloaded = []
        worker.on_unload = lambda: (unloaded.append(True), controller._worker_unloaded())
        class StubProc:
            pid = 999999
            stdin = stdout = stderr = None
            def poll(self):
                return None
            def kill(self):
                pass
            def wait(self, timeout=None):
                raise __import__("subprocess").TimeoutExpired("stub", timeout or 0)
        worker._proc = StubProc()
        worker.emergency_stop()
        time.sleep(0.1)
        self.assertTrue(worker.has_live_process)
        controller._release_model_lock()
        self.assertEqual(unloaded, [])
        self.assertEqual(released, [])
        # Clean up stub so addCleanup doesn't stall.
        with worker._publication_lock:
            worker._terminating_procs.clear()

    def test_runtime_budget_violation_stops_worker(self):
        samples = iter(({"system_available_gb": 16, "process_rss_gb": 0, "process_footprint_gb": 0},
                        {"system_available_gb": 16, "process_rss_gb": 6, "process_footprint_gb": 6}))
        worker = SandboxedWorkerClient(bundle=make_worker(self.tmp.name), verify_fn=lambda p: p)
        self.addCleanup(worker.close)
        controller = AIResourceController(AIResourceConfig(enabled=True), worker,
            measure_resources=lambda: next(samples), monitor_interval=0.02)
        with self.assertRaises(ResourceViolation):
            controller.classify_synthetic("note.txt")
        self.assertFalse(worker.is_running)

    def test_runtime_monitor_stops_active_request(self):
        samples = iter(({"system_available_gb": 16, "process_rss_gb": 0, "process_footprint_gb": 0},
                        {"system_available_gb": 16, "process_rss_gb": 6, "process_footprint_gb": 6}))
        worker = SandboxedWorkerClient(bundle=make_worker(self.tmp.name, delay=5),
                                       request_timeout=2, verify_fn=lambda p: p)
        self.addCleanup(worker.close)
        controller = AIResourceController(AIResourceConfig(enabled=True), worker,
            measure_resources=lambda: next(samples), monitor_interval=0.02)
        with self.assertRaises(ResourceViolation):
            controller.classify_synthetic("note.txt")
        self.assertFalse(worker.is_running)

    def test_disabling_persists_and_prevents_restart(self):
        controller = self.controller()
        controller.set_enabled(False)
        self.assertFalse(load_config(Path(self.tmp.name) / "settings.json").enabled)
        with self.assertRaises(RuntimeError):
            controller.classify_synthetic("note.txt")
        self.assertFalse(controller.worker.is_running)

    def test_malformed_preferences_disable_ai_without_breaking_pet(self):
        path = Path(self.tmp.name) / "bad.json"
        path.write_text("{malformed")
        controller = AIResourceController(config_path=path)
        self.assertFalse(controller.config.enabled)
        self.assertEqual(controller.state, AIState.DISABLED)
        Pet(100, 100).step(1 / 60, [Platform("floor", 0, 800, 600)], (0, 0, 800, 600), (0, 0))

    def test_stop_during_startup_verification_cannot_publish_worker(self):
        entered = threading.Event()
        release = threading.Event()
        worker_path = make_worker(self.tmp.name)
        def verify(_):
            entered.set()
            release.wait(2)
            return worker_path
        worker = SandboxedWorkerClient(bundle=worker_path, request_timeout=1, verify_fn=verify)
        self.addCleanup(worker.close)
        controller = AIResourceController(AIResourceConfig(enabled=True), worker,
            config_path=Path(self.tmp.name) / "settings.json",
            measure_resources=lambda: {"system_available_gb": 16, "process_rss_gb": 0, "process_footprint_gb": 0})
        outcome = []
        thread = threading.Thread(target=lambda: self._capture(outcome, controller))
        thread.start()
        self.assertTrue(entered.wait(1))
        controller.stop()
        release.set()
        thread.join(1)
        self.assertFalse(thread.is_alive())
        self.assertFalse(worker.is_running)
        self.assertFalse(load_config(Path(self.tmp.name) / "settings.json").enabled)
        self.assertEqual(controller.state, AIState.DISABLED)

    def test_cancelled_startup_does_not_overwrite_new_enable_state(self):
        entered, release = threading.Event(), threading.Event()
        path = make_worker(self.tmp.name)
        def verify(_):
            entered.set()
            release.wait(2)
            return path
        worker = SandboxedWorkerClient(bundle=path, request_timeout=1, verify_fn=verify)
        self.addCleanup(worker.close)
        controller = AIResourceController(AIResourceConfig(enabled=True), worker,
            config_path=Path(self.tmp.name) / "settings.json",
            measure_resources=lambda: {"system_available_gb": 16, "process_rss_gb": 0, "process_footprint_gb": 0})
        outcome = []
        request = threading.Thread(target=lambda: self._capture(outcome, controller))
        request.start()
        self.assertTrue(entered.wait(1))
        controller.stop()
        controller.set_enabled(True)
        release.set()
        request.join(1)
        self.assertFalse(request.is_alive())
        self.assertTrue(controller.config.enabled)
        self.assertEqual(controller.state, AIState.STANDBY)
        self.assertFalse(worker.is_running)

    def test_concurrent_stop_and_enable_are_serialized(self):
        controller = self.controller()
        barrier = threading.Barrier(3)
        failures = []
        def call(method, value):
            try:
                barrier.wait()
                method(value)
            except Exception as exc:
                failures.append(exc)
        first = threading.Thread(target=call, args=(controller.set_enabled, False))
        second = threading.Thread(target=call, args=(controller.set_enabled, True))
        first.start(); second.start(); barrier.wait(); first.join(); second.join()
        self.assertFalse(failures)
        self.assertEqual(controller.config.enabled, load_config(Path(self.tmp.name) / "settings.json").enabled)
        self.assertEqual(controller.state, AIState.STANDBY if controller.config.enabled else AIState.DISABLED)
        self.assertFalse(controller.worker.is_running)

    def test_lockout_survives_enable_disable_until_review_reset(self):
        controller = self.controller()
        controller.worker.locked_out = True
        controller.set_enabled(False)
        controller.set_enabled(True)
        self.assertTrue(controller.worker.locked_out)
        self.assertEqual(controller.state, AIState.SECURITY_LOCKOUT)
        with self.assertRaises(ValueError):
            controller.reset_after_security_review()
        controller.reset_after_security_review(reviewed=True)
        self.assertFalse(controller.worker.locked_out)

    def test_runtime_sampler_exception_and_invalid_value_stop_worker(self):
        invalid_samples = (
            RuntimeError("sampler unavailable"),
            float("nan"),
            {"system_available_gb": float("nan"), "process_rss_gb": 0, "process_footprint_gb": 0},
        )
        for bad in invalid_samples:
            with self.subTest(bad=bad):
                samples = iter(({"system_available_gb": 16, "process_rss_gb": 0, "process_footprint_gb": 0}, bad))
                def measure():
                    value = next(samples)
                    if isinstance(value, Exception):
                        raise value
                    return value
                worker = SandboxedWorkerClient(bundle=make_worker(self.tmp.name, delay=1),
                    request_timeout=1.5, verify_fn=lambda p: p)
                self.addCleanup(worker.close)
                controller = AIResourceController(AIResourceConfig(enabled=True), worker,
                    measure_resources=measure, monitor_interval=0.02)
                with self.assertRaises(ResourceViolation):
                    controller.classify_synthetic("note.txt")
                self.assertFalse(worker.is_running)
                self.assertTrue(controller._resource_blocked)
                self.assertEqual(controller.state, AIState.ERROR)
                self.assertIn("resource", controller.last_error.casefold())

    def test_memory_pressure_during_idle_stops_worker(self):
        pressure = threading.Event()
        controller = self.controller(monitor_interval=0.02)
        controller.memory_pressure = pressure.is_set
        controller.classify_synthetic("note.txt")
        self.assertTrue(controller.worker.is_running)
        pressure.set()
        deadline = time.monotonic() + 1
        while controller.worker.is_running and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertFalse(controller.worker.is_running)
        self.assertEqual(controller.state, AIState.ERROR)
        with self.assertRaises(ResourceViolation):
            controller.classify_synthetic("again.txt")

    def test_runtime_accounting_does_not_repeat_preload_allocation_requirement(self):
        calls = 0
        def measure():
            nonlocal calls
            calls += 1
            return {"system_available_gb": 8 if calls == 1 else 2,
                    "process_rss_gb": 0.5, "process_footprint_gb": 0.6}
        worker = SandboxedWorkerClient(bundle=make_worker(self.tmp.name, delay=0.1),
            idle_timeout=3, request_timeout=1, verify_fn=lambda p: p)
        self.addCleanup(worker.close)
        controller = AIResourceController(AIResourceConfig(enabled=True), worker,
            measure_resources=measure, monitor_interval=0.02)
        controller.classify_synthetic("note.txt")
        self.assertTrue(worker.is_running)
        self.assertEqual(controller.state, AIState.IDLE)

    def test_apply_config_persists_and_unloads_before_new_limits(self):
        controller = self.controller(idle=10)
        controller.classify_synthetic("note.txt")
        self.assertTrue(controller.worker.is_running)
        changed = AIResourceConfig(enabled=True, preset="Custom", model="qwen3-1.7b",
                                   ram_budget_gb=4, cpu_threads=2, context_tokens=2048)
        controller.apply_config(changed)
        self.assertFalse(controller.worker.is_running)
        self.assertEqual(load_config(Path(self.tmp.name) / "settings.json"), changed)

    def test_failed_config_persistence_preserves_active_settings(self):
        from unittest.mock import patch
        controller = self.controller()
        original = controller.config
        changed = AIResourceConfig.from_preset("Eco", enabled=True)
        with patch("kitty.ai_controller.save_config", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                controller.apply_config(changed)
        self.assertEqual(controller.config, original)

    def test_missing_running_worker_rss_fails_closed(self):
        worker = SandboxedWorkerClient(bundle=make_worker(self.tmp.name, delay=1),
            request_timeout=1.5, verify_fn=lambda p: p)
        self.addCleanup(worker.close)
        measure = lambda pid=None: {"system_available_gb": 16, "process_rss_gb": None if pid else 0,
                                    "process_footprint_gb": None if pid else 0}
        controller = AIResourceController(AIResourceConfig(enabled=True), worker,
            measure_resources=measure, monitor_interval=0.02)
        with self.assertRaises(ResourceViolation):
            controller.classify_synthetic("note.txt")
        self.assertFalse(worker.is_running)

    def test_missing_physical_footprint_fails_closed(self):
        worker = SandboxedWorkerClient(bundle=make_worker(self.tmp.name), verify_fn=lambda p: p)
        self.addCleanup(worker.close)
        controller = AIResourceController(AIResourceConfig(enabled=True), worker,
            measure_resources=lambda pid=None: {"system_available_gb": 16, "process_rss_gb": 0},
            monitor_interval=0.02)
        with self.assertRaises(ResourceViolation):
            controller.classify_synthetic("note.txt")
        self.assertFalse(worker.is_running)

    def test_configuration_updates_cannot_clear_persisted_lockout(self):
        controller = self.controller()
        controller.record_security_lockout("test isolation failure")
        requested = AIResourceConfig.from_preset("Eco", enabled=True, security_lockout=False)
        controller.apply_config(requested)
        self.assertTrue(controller.config.security_lockout)
        self.assertTrue(load_config(Path(self.tmp.name) / "settings.json").security_lockout)
        self.assertTrue(controller.worker.locked_out)
        self.assertEqual(controller.state, AIState.SECURITY_LOCKOUT)

    def test_apply_and_lockout_recording_are_serialized(self):
        from unittest.mock import patch
        controller = self.controller()
        entered, release = threading.Event(), threading.Event()
        original_save = save_config
        calls = 0
        calls_lock = threading.Lock()
        def delayed_save(config, path):
            nonlocal calls
            with calls_lock:
                calls += 1
                first = calls == 1
            if first:
                entered.set()
                release.wait(1)
            return original_save(config, path)
        changed = AIResourceConfig.from_preset("Eco", enabled=True)
        with patch("kitty.ai_controller.save_config", side_effect=delayed_save):
            apply_thread = threading.Thread(target=controller.apply_config, args=(changed,))
            lockout_thread = threading.Thread(
                target=controller.record_security_lockout, args=("racing diagnostic failure",))
            apply_thread.start()
            self.assertTrue(entered.wait(1))
            lockout_thread.start()
            release.set()
            apply_thread.join(2); lockout_thread.join(2)
        self.assertFalse(apply_thread.is_alive())
        self.assertFalse(lockout_thread.is_alive())
        self.assertTrue(controller.config.security_lockout)
        self.assertTrue(load_config(Path(self.tmp.name) / "settings.json").security_lockout)

    def test_apply_config_and_inference_use_consistent_lock_order(self):
        entered_worker_lock = threading.Event()
        apply_waiting_for_worker = threading.Event()
        continue_inference = threading.Event()
        worker = SandboxedWorkerClient(
            bundle=make_worker(self.tmp.name), idle_timeout=10, request_timeout=5,
            verify_fn=lambda p: p,
        )
        self.addCleanup(worker.close)
        config = AIResourceConfig.cpu_only(
            enabled=True, preset="Custom", model="qwen3-1.7b", ram_budget_gb=3,
            cpu_threads=2, context_tokens=2048, max_generated_tokens=128,
            request_timeout_seconds=5, idle_unload_seconds=10,
        )
        controller = AIResourceController(
            config, worker, config_path=Path(self.tmp.name) / "settings.json",
            measure_resources=lambda *_: {
                "system_available_gb": 16, "process_rss_gb": 0,
                "process_footprint_gb": 0,
            },
        )
        self.addCleanup(controller.stop)

        def inference(prompt, *, before_model_load=None, **_kwargs):
            with worker._lock:
                entered_worker_lock.set()
                continue_inference.wait(2)
                before_model_load()
                return {
                    "text": "synthetic result", "load_time_ms": 0,
                    "inference_time_ms": 0, "prompt_tokens": 1,
                    "generated_tokens": 1, "tokens_per_second": 1,
                    "cpu_percent": 1,
                }

        worker.infer_synthetic = inference
        original_serialized = worker.run_serialized

        def observed_serialized(callback):
            apply_waiting_for_worker.set()
            return original_serialized(callback)

        worker.run_serialized = observed_serialized
        outcome = []

        def request():
            try:
                outcome.append(controller.infer_synthetic("synthetic prompt"))
            except BaseException as exc:
                outcome.append(exc)

        request_thread = threading.Thread(target=request)
        request_thread.start()
        self.assertTrue(entered_worker_lock.wait(1))
        updated = AIResourceConfig(**{**config.__dict__, "idle_unload_seconds": 1})
        apply_future = controller.apply_config_async(updated)
        self.assertTrue(apply_waiting_for_worker.wait(1))
        self.assertFalse(apply_future.done())
        continue_inference.set()
        request_thread.join(2)
        apply_future.result(timeout=2)
        self.assertFalse(request_thread.is_alive())
        self.assertEqual(len(outcome), 1)
        self.assertEqual(outcome[0]["text"], "synthetic result")
        self.assertEqual(controller.config.idle_unload_seconds, 1)

    def test_persisted_security_lockout_survives_controller_restart(self):
        path = Path(self.tmp.name) / "settings.json"
        save_config(AIResourceConfig(enabled=True, security_lockout=True), path)
        worker = SandboxedWorkerClient(bundle=make_worker(self.tmp.name), verify_fn=lambda p: p)
        self.addCleanup(worker.close)
        controller = AIResourceController(config_path=path, worker=worker)
        self.assertTrue(worker.locked_out)
        self.assertEqual(controller.state, AIState.SECURITY_LOCKOUT)
        with self.assertRaises(IsolationError):
            controller.classify_synthetic("note.txt")

    def test_idle_timeout_change_reschedules_loaded_worker(self):
        worker = SandboxedWorkerClient(bundle=make_worker(self.tmp.name), idle_timeout=20,
            verify_fn=lambda p: p)
        self.addCleanup(worker.close)
        self.assertTrue(worker.ping())
        worker.set_idle_timeout(0.05)
        deadline = time.monotonic() + 1
        while worker.is_running and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertFalse(worker.is_running)


    @unittest.skipUnless(sys.platform == "darwin", "Native macOS sampler requires macOS")
    def test_native_sampler_reports_labeled_memory_and_worker_metrics(self):
        from kitty.ai_macos import NativeMacResourceSampler
        sampler = NativeMacResourceSampler(process_lookup=lambda pid: {
            "rss_bytes": 100, "physical_footprint_bytes": 120,
            "footprint_source": "test", "cpu_percent": 1.5, "status": "running",
        })
        sample = sampler.snapshot(4321)
        self.assertGreater(sample["total_physical_memory_bytes"], 0)
        self.assertGreaterEqual(sample["process_available_memory_bytes"], 0)
        self.assertIn("process-specific", sample["process_available_memory_kind"])
        if sample["system_available_memory_bytes"] is not None:
            self.assertIn("system-wide", sample["system_available_memory_kind"])
        self.assertIn("estimated", sample["memory_pressure_kind"])
        self.assertEqual(sample["worker"]["rss_bytes"], 100)
        self.assertIn(sample["thermal_state"], ("Nominal", "Fair", "Serious", "Critical", "Unknown"))
        native_sampler = NativeMacResourceSampler()
        native = native_sampler.snapshot(os.getpid())
        self.assertGreater(native["worker"]["rss_bytes"], 0)
        self.assertEqual(native["worker"]["status"], "running")
        time.sleep(0.02)
        self.assertIsNotNone(native_sampler.snapshot(os.getpid())["worker"]["cpu_percent"])

    def test_menu_and_native_windows_are_wired_to_one_controller(self):
        root = Path(__file__).resolve().parents[1]
        app_source = (root / "kitty" / "app.py").read_text(encoding="utf-8")
        settings_source = (root / "kitty" / "ai_settings_ui.py").read_text(encoding="utf-8")
        self.assertIn("AI_CONTROLLER = AIResourceController", app_source)
        for label in ("Enable local AI", "Test Local AI", "AI Settings", "Resource Usage", "Stop AI Immediately"):
            self.assertIn(label, app_source)
        self.assertIn("show_settings", settings_source)
        self.assertIn("show_resources", settings_source)
        self.assertIn("model_status", settings_source)
        self.assertIn("apply_settings_async", settings_source)
        self.assertIn("guaranteed hard memory limit", settings_source)

    def test_emergency_stop_interrupts_active_request(self):
        controller = self.controller(delay=5)
        outcome = []
        thread = threading.Thread(target=lambda: self._capture(outcome, controller))
        thread.start()
        deadline = time.monotonic() + 2
        while controller.state != AIState.PROCESSING and time.monotonic() < deadline:
            time.sleep(0.01)
        start = time.monotonic()
        controller.stop()
        thread.join(1)
        self.assertFalse(thread.is_alive())
        self.assertLess(time.monotonic() - start, 1)
        self.assertTrue(outcome and isinstance(outcome[0], RuntimeError))

    def test_cancel_active_inference_keeps_ai_enabled_without_lockout(self):
        worker = SandboxedWorkerClient(
            bundle=make_worker(self.tmp.name, delay=5), request_timeout=10,
            idle_timeout=30, verify_fn=lambda p: p,
        )
        self.addCleanup(worker.close)
        config = AIResourceConfig.cpu_only(
            enabled=True, preset="Custom", model="qwen3-1.7b", ram_budget_gb=3,
            cpu_threads=2, context_tokens=2048, max_generated_tokens=128,
            request_timeout_seconds=10, idle_unload_seconds=30,
        )
        controller = AIResourceController(
            config, worker, config_path=Path(self.tmp.name) / "settings.json",
            measure_resources=lambda *_: {
                "system_available_gb": 16, "process_rss_gb": 0,
                "process_footprint_gb": 0,
            },
        )
        self.addCleanup(controller.stop)
        future = controller.infer_synthetic_async("synthetic conversation test")
        deadline = time.monotonic() + 2
        while not worker.is_ready and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(worker.is_ready)
        controller.cancel_active_request()
        with self.assertRaises(WorkerCancelled):
            future.result(timeout=2)
        self.assertTrue(controller.config.enabled)
        self.assertFalse(worker.locked_out)
        self.assertFalse(worker.is_running)
        self.assertEqual(controller.state, AIState.STANDBY)

    @staticmethod
    def _capture(outcome, controller):
        try:
            controller.classify_synthetic("note.txt")
        except Exception as exc:
            outcome.append(exc)

    def test_security_lockout_is_preserved(self):
        class LockedWorker:
            locked_out = True
            is_running = False
            def emergency_stop(self):
                pass
            def classify_synthetic(self, *args):
                raise IsolationError("locked")
        controller = AIResourceController(AIResourceConfig(enabled=True), LockedWorker(),
            measure_resources=lambda: {"system_available_gb": 16, "process_rss_gb": 0, "process_footprint_gb": 0})
        with self.assertRaises(IsolationError):
            controller.classify_synthetic("note.txt")
        self.assertEqual(controller.state, AIState.SECURITY_LOCKOUT)

    def test_worker_failure_can_recover(self):
        controller = self.controller()
        controller.worker.bundle = Path(self.tmp.name) / "missing"
        with self.assertRaises(IsolationError):
            controller.classify_synthetic("note.txt")
        self.assertEqual(controller.state, AIState.SECURITY_LOCKOUT)
        controller.worker.reset_after_warning()
        controller.worker.bundle = make_worker(self.tmp.name)
        self.assertEqual(controller.classify_synthetic("note.txt").destination, "Documents")

    def test_immediate_and_delayed_idle_unload(self):
        immediate = self.controller(idle=0)
        immediate.classify_synthetic("note.txt")
        deadline = time.monotonic() + 1
        while immediate.worker.is_running and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertFalse(immediate.worker.is_running)
        delayed = self.controller(idle=0.15)
        delayed.classify_synthetic("note.txt")
        self.assertTrue(delayed.worker.is_running)
        time.sleep(0.25)
        self.assertFalse(delayed.worker.is_running)
        self.assertEqual(delayed.state, AIState.STANDBY)

    def test_request_deadline_covers_slow_response(self):
        worker = SandboxedWorkerClient(bundle=make_worker(self.tmp.name, delay=1),
                                       request_timeout=2, verify_fn=lambda p: p)
        self.addCleanup(worker.close)
        self.assertEqual(set(worker.verify_isolation()), set(EXPECTED_CHECKS))
        worker.request_timeout = 0.2
        started = time.monotonic()
        with self.assertRaises(WorkerTimeout):
            worker.classify_synthetic("note.txt")
        self.assertLess(time.monotonic() - started, 0.7)
        self.assertFalse(worker.locked_out)


@unittest.skipUnless(
    sys.platform == "darwin" and os.environ.get("CURSORKITTY_TEST_LLAMA") == "1",
    "Controller Qwen3 integration tests require macOS and CURSORKITTY_TEST_LLAMA=1.",
)
class AIActualControllerLLMTests(unittest.TestCase):
    """Real model/controller checks use only fixed synthetic prompts and real admission."""

    def setUp(self):
        from kitty.ai_macos import NativeMacResourceSampler
        from kitty.ai_worker import DEFAULT_BUNDLE

        if not (DEFAULT_BUNDLE / "Contents/Resources/Qwen3-1.7B-Q4_K_M.gguf").is_file():
            self.skipTest("Manually installed Qwen3 1.7B model is unavailable.")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.sampler = NativeMacResourceSampler()
        self.worker = SandboxedWorkerClient(bundle=DEFAULT_BUNDLE, request_timeout=60, idle_timeout=0)
        self.addCleanup(self._cleanup_worker_and_lock)

    def _cleanup_worker_and_lock(self):
        self.worker.close()
        deadline = time.monotonic() + 3.0
        while self.worker.has_live_process and time.monotonic() < deadline:
            time.sleep(0.01)
        self.sampler.release_model_lock()

    def controller(self, *, timeout=60, idle=0, output=128, budget=3):
        config = AIResourceConfig.cpu_only(
            enabled=True, preset="Custom", model="qwen3-1.7b", ram_budget_gb=budget,
            cpu_threads=2, context_tokens=2048, max_generated_tokens=output,
            request_timeout_seconds=timeout, idle_unload_seconds=idle,
        )
        return AIResourceController(
            config, self.worker, config_path=Path(self.tmp.name) / "settings.json",
            measure_resources=self.sampler,
            low_power_mode=self.sampler.low_power_mode,
            memory_pressure=self.sampler.memory_pressure,
            monitor_interval=0.1,
            hardware_validator=self.sampler.validate_config,
        )

    def test_actual_controller_refuses_when_disabled(self):
        controller = self.controller()
        controller.set_enabled(False)
        with self.assertRaises(RuntimeError):
            controller.infer_synthetic("Reply exactly: synthetic disabled test.")
        self.assertFalse(self.worker.is_running)
        self.assertFalse(controller.model_loaded)

    def test_conversational_prompt_uses_controller_inference(self):
        from kitty.conversation import ConversationSession, parse_model_reply

        session = ConversationSession()
        prompt = session.build_prompt(
            "Kitty, how are you feeling? Suggest something we can do.",
            {"character": "shadow", "mood": 70, "energy": 55, "bond": 8,
             "behaviour": "observe", "mode": "play", "playfulness": 70},
        )
        controller = self.controller()
        result = controller.infer_synthetic(prompt)
        reply = parse_model_reply(result["text"])
        self.assertTrue(reply.text)
        self.assertTrue(reply.action is None or reply.action in ("play", "pause", "chase", "calm", "switch_shadow", "switch_snow"))

    def test_actual_controller_insufficient_memory_rejects_before_worker_start(self):
        # A 16 GiB monitored budget plus 1.5 GiB reserve is intentionally
        # impossible on this 16 GiB host; no mocked measurement or bypass.
        controller = self.controller(budget=16)
        with self.assertRaisesRegex(ResourceViolation, "available memory"):
            controller.infer_synthetic("Reply exactly: synthetic admission test.")
        self.assertFalse(self.worker.is_running)
        self.assertFalse(controller.model_loaded)

    def test_actual_controller_repeated_independent_requests_clear_context(self):
        controller = self.controller(idle=60)
        first = controller.infer_synthetic(
            "The test code word is ALPHA. Reply with only the code word."
        )
        self.assertTrue(controller.model_loaded)
        self.assertTrue(self.worker.is_running)
        second = controller.infer_synthetic(
            "The test code word is BRAVO. Reply with only the code word."
        )
        self.assertIn("BRAVO", second["text"].upper())
        self.assertNotIn("ALPHA", second["text"].upper())
        self.assertGreater(first["generated_tokens"], 0)
        self.assertTrue(controller.model_loaded)
        self.assertTrue(self.worker.is_running)

    def test_actual_controller_immediate_unload(self):
        controller = self.controller(idle=0)
        result = controller.infer_synthetic("Reply exactly: immediate unload synthetic test.")
        self.assertGreater(result["generated_tokens"], 0)
        deadline = time.monotonic() + 2
        while ((self.worker.is_running or controller.state != AIState.STANDBY)
               and time.monotonic() < deadline):
            time.sleep(0.01)
        self.assertFalse(self.worker.is_running)
        self.assertFalse(controller.model_loaded)
        self.assertEqual(controller.state, AIState.STANDBY)

    def test_actual_controller_async_call_keeps_caller_responsive(self):
        controller = self.controller()
        started = time.monotonic()
        future = controller.infer_synthetic_async("Reply exactly: asynchronous synthetic test.")
        self.assertLess(time.monotonic() - started, 0.1)
        self.assertTrue(future.result(timeout=60)["text"])

    def test_actual_controller_emergency_stop_during_inference(self):
        controller = self.controller(idle=60, output=512)
        future = controller.infer_synthetic_async(
            "Write a long synthetic continuation containing numbered short words until the token limit."
        )
        deadline = time.monotonic() + 30
        while (not self.worker.is_ready and not future.done()
               and time.monotonic() < deadline):
            time.sleep(0.01)
        self.assertTrue(self.worker.is_ready, "worker did not enter the active request")
        time.sleep(0.1)
        self.assertFalse(future.done(), "synthetic inference completed before emergency stop")
        controller.stop()
        with self.assertRaises(WorkerCancelled):
            future.result(timeout=5)
        self.assertFalse(self.worker.is_running)
        self.assertFalse(controller.model_loaded)
        self.assertEqual(controller.state, AIState.DISABLED)
        deadline = time.monotonic() + 3.0
        while (self.worker.has_live_process or self.sampler.model_lock_held) and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertFalse(self.worker.has_live_process)
        self.assertFalse(self.sampler.model_lock_held)

    def test_actual_controller_request_timeout_is_not_security_lockout(self):
        # Verify the sandbox with a normal deadline before applying the short
        # request timeout. This tests model-load/inference IPC, not startup.
        self.worker.set_idle_timeout(60)
        self.worker.verify_isolation()
        controller = self.controller(timeout=0.35, idle=60, output=512)
        self.assertTrue(self.worker.is_running)
        self.assertFalse(self.worker.model_loaded)
        with self.assertRaises(WorkerTimeout):
            controller.infer_synthetic(
                "Write a long synthetic continuation containing numbered words until the token limit."
            )
        self.assertFalse(self.worker.locked_out)
        self.assertFalse(self.worker.is_running)
        self.assertFalse(controller.model_loaded)


if __name__ == "__main__":
    unittest.main()
