import threading
import unittest

from kitty.adaptive_resources import (
    AdaptiveRetryPolicy,
    VERIFIED_PROFILES,
    estimate_prompt_tokens,
    select_adaptive_profile,
)
from kitty.ai_config import AIResourceConfig
from kitty.ai_controller import AIResourceController, AIState, ResourceViolation
from kitty.ai_worker import IsolationError, WorkerCancelled
from kitty.physics import Pet, Platform


class FakeWorker:
    def __init__(self, *, locked_out=False, fail_with=None, fail_sequence=None, on_infer=None):
        self.locked_out = locked_out
        self.fail_with = fail_with
        self.fail_sequence = list(fail_sequence or [])
        self.on_infer = on_infer
        self.is_running = False
        self.is_ready = False
        self.has_live_process = False
        self.model_installed = True
        self.model_loaded = False
        self.pid = None
        self.request_timeout = 15.0
        self.idle_timeout = 120.0
        self.on_unload = None
        self.calls = []
        self.admission_calls = 0
        self.closed = 0

    def set_idle_timeout(self, t):
        self.idle_timeout = t

    def resume(self):
        pass

    def close(self):
        self.closed += 1
        self.is_running = False
        self.has_live_process = False
        self.model_loaded = False

    def emergency_stop(self):
        self.is_running = False
        self.has_live_process = False

    def finish_activity(self):
        pass

    def infer_synthetic(self, prompt, **kwargs):
        self.calls.append((prompt, dict(kwargs)))
        cb = kwargs.get("before_model_load")
        if cb is not None and not self.model_loaded:
            self.admission_calls += 1
            cb()
        if self.on_infer is not None:
            self.on_infer(prompt, kwargs)
        if self.fail_sequence:
            err = self.fail_sequence.pop(0)
            if err is not None:
                raise err
        if self.fail_with is not None:
            raise self.fail_with
        self.is_running = True
        self.model_loaded = True
        return {
            "text": "synthetic ok",
            "load_time_ms": 1.0,
            "inference_time_ms": 1.0,
            "prompt_tokens": 10,
            "generated_tokens": 2,
            "tokens_per_second": 2.0,
            "cpu_percent": 10.0,
        }


class AdaptiveResourceTests(unittest.TestCase):
    def test_manual_limits_are_hard_maximums_and_no_2gb_rss_profile(self):
        for p in VERIFIED_PROFILES:
            self.assertGreaterEqual(p.ram_budget_gb, 2.5)
        p = select_adaptive_profile(
            mode="Performance",
            max_ram_budget_gb=2.5,
            max_cpu_threads=2,
            system_available_gb=12.0,
            prompt_tokens=300,
            max_generated_tokens=160,
        )
        self.assertIsNotNone(p)
        self.assertLessEqual(p.ram_budget_gb, 2.5)
        self.assertLessEqual(p.cpu_threads, 2)

    def test_never_selects_context_smaller_than_prompt_plus_output(self):
        p = select_adaptive_profile(
            mode="Eco",
            max_ram_budget_gb=3.0,
            max_cpu_threads=4,
            system_available_gb=10.0,
            prompt_tokens=1200,
            max_generated_tokens=200,
        )
        self.assertIsNotNone(p)
        self.assertGreaterEqual(p.context_tokens, 1400)
        none_p = select_adaptive_profile(
            mode="Adaptive",
            max_ram_budget_gb=3.0,
            max_cpu_threads=4,
            system_available_gb=10.0,
            prompt_tokens=5000,
            max_generated_tokens=200,
        )
        self.assertIsNone(none_p)
        self.assertGreater(estimate_prompt_tokens("hello" * 100), 100)

    def test_deferred_request_waits_then_succeeds_on_stable_memory(self):
        # Simulate browsing/coding contention freeing up after two low readings.
        readings = iter([3.2, 3.4, 5.5, 5.6, 5.6, 5.6])
        worker = FakeWorker()
        states_seen = []
        controller = AIResourceController(
            AIResourceConfig.cpu_only(enabled=True, model="qwen3-1.7b", ram_budget_gb=3.0, cpu_threads=2),
            worker,
            measure_resources=lambda: {"system_available_gb": next(readings, 5.6), "process_rss_gb": 0.5, "process_footprint_gb": 0.5},
        )
        orig_set_state = controller._set_state
        controller._set_state = lambda st: (states_seen.append(st), orig_set_state(st))

        out = controller.infer_synthetic_adaptive(
            "synthetic invoice",
            mode="Adaptive",
            retry_policy=AdaptiveRetryPolicy(max_attempts=4, initial_delay_s=0.01, sample_interval_s=0.0),
            sleep_fn=lambda _d: None,
        )
        self.assertIn(AIState.WAITING_FOR_RESOURCES, states_seen)
        self.assertEqual(out["result"]["text"], "synthetic ok")
        # Pet physics remains fully independent.
        pet = Pet(100, 100)
        pet.step(1 / 60, [Platform("floor", 0, 800, 600)], (0, 0, 800, 600), (0, 0))
        self.assertGreater(pet.y, 100)

    def test_cancellation_during_waiting_for_resources(self):
        cancel = threading.Event()
        cancel.set()
        controller = AIResourceController(
            AIResourceConfig.cpu_only(enabled=True, model="qwen3-1.7b", ram_budget_gb=3.0, cpu_threads=2),
            FakeWorker(),
            measure_resources=lambda: {"system_available_gb": 2.0, "process_rss_gb": 0.0, "process_footprint_gb": 0.0},
        )
        with self.assertRaises(WorkerCancelled):
            controller.infer_synthetic_adaptive(
                "synthetic prompt",
                cancel_event=cancel,
                retry_policy=AdaptiveRetryPolicy(max_attempts=3, initial_delay_s=0.01),
            )

    def test_unavailable_memory_and_security_violation_never_retry(self):
        calls = 0
        def unavailable():
            nonlocal calls
            calls += 1
            return {"system_available_gb": None, "process_rss_gb": 0.0, "process_footprint_gb": 0.0}
        c1 = AIResourceController(
            AIResourceConfig.cpu_only(enabled=True, model="qwen3-1.7b", ram_budget_gb=3.0, cpu_threads=2),
            FakeWorker(), measure_resources=unavailable,
        )
        with self.assertRaises(ResourceViolation):
            c1.infer_synthetic_adaptive("synthetic")
        self.assertEqual(calls, 1)

        c2 = AIResourceController(
            AIResourceConfig.cpu_only(enabled=True, model="qwen3-1.7b", ram_budget_gb=3.0, cpu_threads=2),
            FakeWorker(locked_out=True),
            measure_resources=lambda: {"system_available_gb": 8.0, "process_rss_gb": 0.0, "process_footprint_gb": 0.0},
        )
        with self.assertRaises(IsolationError):
            c2.infer_synthetic_adaptive("synthetic")

    def test_runtime_budget_violation_is_not_retried(self):
        c = AIResourceController(
            AIResourceConfig.cpu_only(enabled=True, model="qwen3-1.7b", ram_budget_gb=3.0, cpu_threads=2),
            FakeWorker(fail_with=ResourceViolation("Worker RSS exceeded budget.")),
            measure_resources=lambda: {"system_available_gb": 8.0, "process_rss_gb": 0.0, "process_footprint_gb": 0.0},
        )
        with self.assertRaises(ResourceViolation):
            c.infer_synthetic_adaptive("synthetic")

    def test_selected_profile_reaches_worker_without_mutating_config(self):
        worker = FakeWorker()
        orig_cfg = AIResourceConfig.cpu_only(
            enabled=True, model="qwen3-1.7b", ram_budget_gb=4.0, cpu_threads=4, context_tokens=4096
        )
        controller = AIResourceController(
            orig_cfg,
            worker,
            measure_resources=lambda: {"system_available_gb": 4.2, "process_rss_gb": 0.2, "process_footprint_gb": 0.2},
        )
        out = controller.infer_synthetic_adaptive(
            "synthetic short prompt",
            mode="Adaptive",
            retry_policy=AdaptiveRetryPolicy(max_attempts=1),
        )
        self.assertEqual(len(worker.calls), 1)
        _prompt, kwargs = worker.calls[0]
        # At 4.2 GiB available, only 2.5 GiB profiles fit (2.5 + 1.5 = 4.0 <= 4.2).
        selected = next(p for p in VERIFIED_PROFILES if p.name == out["profile"])
        self.assertLessEqual(selected.ram_budget_gb, 2.5)
        self.assertEqual(kwargs["cpu_threads"], selected.cpu_threads)
        self.assertEqual(kwargs["context_tokens"], selected.context_tokens)
        # User's saved config must remain untouched.
        self.assertEqual(controller.config.ram_budget_gb, 4.0)
        self.assertEqual(controller.config.cpu_threads, 4)
        self.assertEqual(controller.config.context_tokens, 4096)
        # Immediate unload occurred.
        self.assertGreaterEqual(worker.closed, 1)

    def test_2_5_gib_profile_admits_at_4_0_gib_available(self):
        p = select_adaptive_profile(
            mode="Adaptive",
            max_ram_budget_gb=3.0,
            max_cpu_threads=4,
            max_context_tokens=4096,
            system_available_gb=4.0,
            prompt_tokens=200,
            max_generated_tokens=160,
        )
        self.assertIsNotNone(p)
        self.assertEqual(p.ram_budget_gb, 2.5)
        self.assertLessEqual(p.context_tokens, 2048)
        # Below 4.0 GiB cannot admit even the 2.5 GiB profile with 1.5 GiB reserve.
        self.assertIsNone(select_adaptive_profile(
            mode="Adaptive",
            max_ram_budget_gb=3.0,
            max_cpu_threads=4,
            max_context_tokens=4096,
            system_available_gb=3.9,
            prompt_tokens=200,
            max_generated_tokens=160,
        ))

    def test_runtime_monitoring_uses_effective_request_budget(self):
        worker = FakeWorker()
        controller = AIResourceController(
            AIResourceConfig.cpu_only(enabled=True, model="qwen3-1.7b", ram_budget_gb=4.0, cpu_threads=4),
            worker,
            measure_resources=lambda: {"system_available_gb": 8.0, "process_rss_gb": 2.7, "process_footprint_gb": 2.7},
        )
        with self.assertRaises(ResourceViolation):
            controller._runtime_check(effective_budget_gb=2.5)

    def test_tokenizer_context_overflow_steps_up_without_truncating(self):
        worker = FakeWorker(fail_sequence=[RuntimeError("Prompt exceeds configured context"), None])
        controller = AIResourceController(
            AIResourceConfig.cpu_only(enabled=True, model="qwen3-1.7b", ram_budget_gb=3.0, cpu_threads=2, context_tokens=4096),
            worker,
            measure_resources=lambda: {"system_available_gb": 8.0, "process_rss_gb": 0.1, "process_footprint_gb": 0.1},
        )
        prompt = "x " * 100
        out = controller.infer_synthetic_adaptive(prompt, mode="Eco", retry_policy=AdaptiveRetryPolicy(max_attempts=1))
        self.assertEqual(out["result"]["text"], "synthetic ok")
        self.assertEqual(len(worker.calls), 2)
        first_ctx = worker.calls[0][1]["context_tokens"]
        second_ctx = worker.calls[1][1]["context_tokens"]
        self.assertGreater(second_ctx, first_ctx)
        # Prompt must never be truncated on retry.
        self.assertEqual(worker.calls[0][0], prompt)
        self.assertEqual(worker.calls[1][0], prompt)

    def test_async_adaptive_and_entry_points(self):
        worker = FakeWorker()
        controller = AIResourceController(
            AIResourceConfig.cpu_only(enabled=True, model="qwen3-1.7b", ram_budget_gb=3.0, cpu_threads=2),
            worker,
            measure_resources=lambda: {"system_available_gb": 8.0, "process_rss_gb": 0.1, "process_footprint_gb": 0.1},
        )
        fut = controller.infer_synthetic_adaptive_async("synthetic async", mode="Adaptive")
        out = fut.result(timeout=5)
        self.assertEqual(out["result"]["text"], "synthetic ok")

        # Cancel before deferred attempt starts.
        cancel = threading.Event()
        cancel.set()
        c_fut = controller.infer_synthetic_adaptive_async("cancelled", cancel_event=cancel)
        with self.assertRaises(WorkerCancelled):
            c_fut.result(timeout=5)

        # Verify normal app entry points wire through infer_synthetic_adaptive_async.
        from pathlib import Path
        root = Path(__file__).resolve().parents[1]
        conv_src = (root / "kitty" / "conversation_ui.py").read_text()
        app_src = (root / "kitty" / "app.py").read_text()
        self.assertIn("infer_synthetic_adaptive_async", conv_src)
        self.assertIn("effective_mode", conv_src)
        self.assertIn("infer_synthetic_adaptive_async", app_src)
        self.assertIn("effective_mode", app_src)

    def test_fake_worker_executes_admission_callback_at_4_0_gib_and_refuses_below(self):
        # Exactly 4.0 GiB available admits 2.5 GiB effective budget (2.5 + 1.5 = 4.0).
        worker_ok = FakeWorker()
        c_ok = AIResourceController(
            AIResourceConfig.from_preset("Adaptive", enabled=True),
            worker_ok,
            measure_resources=lambda: {"system_available_gb": 4.0, "process_rss_gb": 0.1, "process_footprint_gb": 0.1},
        )
        out = c_ok.infer_synthetic_adaptive("short synthetic", retry_policy=AdaptiveRetryPolicy(max_attempts=1))
        self.assertEqual(worker_ok.admission_calls, 1)
        self.assertEqual(out["result"]["text"], "synthetic ok")

        # 3.99 GiB must refuse during bounded admission even with 2.5 GiB profile.
        worker_refuse = FakeWorker()
        c_refuse = AIResourceController(
            AIResourceConfig.from_preset("Adaptive", enabled=True),
            worker_refuse,
            measure_resources=lambda: {"system_available_gb": 3.99, "process_rss_gb": 0.1, "process_footprint_gb": 0.1},
        )
        with self.assertRaises(ResourceViolation):
            c_refuse.infer_synthetic_adaptive(
                "short synthetic",
                retry_policy=AdaptiveRetryPolicy(max_attempts=1, initial_delay_s=0.0, sample_interval_s=0.0),
                sleep_fn=lambda _d: None,
            )
        self.assertEqual(worker_refuse.admission_calls, 0)

    def test_previously_loaded_worker_cannot_bypass_admission_on_profile_switch(self):
        worker = FakeWorker()
        worker.is_running = True
        worker.model_loaded = True
        controller = AIResourceController(
            AIResourceConfig.from_preset("Balanced", enabled=True),
            worker,
            measure_resources=lambda: {"system_available_gb": 4.0, "process_rss_gb": 0.1, "process_footprint_gb": 0.1},
        )
        controller.infer_synthetic_adaptive("short synthetic", mode="Eco", retry_policy=AdaptiveRetryPolicy(max_attempts=1))
        # Worker must have been unloaded before loading the new profile so admission ran.
        self.assertGreaterEqual(worker.closed, 2)
        self.assertEqual(worker.admission_calls, 1)

    def test_cancellation_preserved_at_each_transition(self):
        # 1. Stale generation at submission time.
        worker = FakeWorker()
        c = AIResourceController(
            AIResourceConfig.from_preset("Adaptive", enabled=True),
            worker,
            measure_resources=lambda: {"system_available_gb": 8.0, "process_rss_gb": 0.1, "process_footprint_gb": 0.1},
        )
        stale_gen = c.lifecycle_generation - 1
        with self.assertRaises(WorkerCancelled):
            c.infer_synthetic_adaptive("hello", expected_generation=stale_gen)
        self.assertEqual(len(worker.calls), 0)

        # 2. Cancelled during admission (before_model_load).
        def cancel_on_admit(*_args, **_kwargs):
            c2.cancel_active_request()
        w2 = FakeWorker()
        c2 = AIResourceController(
            AIResourceConfig.from_preset("Adaptive", enabled=True),
            w2,
            measure_resources=lambda: {"system_available_gb": 8.0, "process_rss_gb": 0.1, "process_footprint_gb": 0.1},
        )
        orig_preload = c2._preload_admit
        c2._preload_admit = lambda **kw: (cancel_on_admit(), orig_preload(**kw))
        with self.assertRaises(WorkerCancelled):
            c2.infer_synthetic_adaptive("hello", retry_policy=AdaptiveRetryPolicy(max_attempts=1))

        # 3. Cancelled during inference (before result publication).
        c3 = AIResourceController(
            AIResourceConfig.from_preset("Adaptive", enabled=True),
            None,
            measure_resources=lambda: {"system_available_gb": 8.0, "process_rss_gb": 0.1, "process_footprint_gb": 0.1},
        )
        w3 = FakeWorker(on_infer=lambda _p, _kw: c3.cancel_active_request())
        c3.worker = w3
        with self.assertRaises(WorkerCancelled):
            c3.infer_synthetic_adaptive("hello", retry_policy=AdaptiveRetryPolicy(max_attempts=1))

    def test_persisted_operating_mode_round_trip(self):
        import tempfile
        from pathlib import Path
        from kitty.ai_config import load_config, save_config
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ai-resources.json"
            for mode in ("Adaptive", "Eco", "Balanced", "Performance"):
                cfg = AIResourceConfig.from_preset(mode, enabled=True)
                save_config(cfg, path)
                loaded = load_config(path)
                self.assertEqual(loaded.preset, mode)
                self.assertEqual(loaded.model, "qwen3-1.7b")
                self.assertFalse(loaded.gpu_acceleration)
                self.assertEqual(loaded.gpu_offload_layers, 0)


if __name__ == "__main__":
    unittest.main()
