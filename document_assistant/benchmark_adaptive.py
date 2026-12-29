"""Lean CPU-only benchmark for Adaptive Resource Management on Apple M3 (16 GiB).

Benchmarks representative (threads, context_tokens) pairs in ascending resource
order using the existing signed KittyAIWorker.app. Measures load time, peak RSS,
peak physical footprint, system memory before/during/after unload, tokens/sec,
CPU%, actual prompt token count, and classification correctness.
"""
import json
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from kitty.ai_controller import MEMORY_RESERVE_GB
from kitty.ai_macos import NativeMacResourceSampler
from kitty.ai_worker import DEFAULT_BUNDLE, EXPECTED_CHECKS, SandboxedWorkerClient
from kitty.document_classifier import analyze_signals, build_classification_prompt, combine_classification


BENCH_DOC = (
    "INVOICE #2026-441. Bill to: Northwind Demo Lab. "
    "Line item: Synthetic sensor array, subtotal 200 EUR, VAT 19%: 38 EUR. "
    "Total due: 238 EUR. Payment due within 14 days."
)
BENCH_FILE = "scan_041.txt"

# Start from smallest practical configurations; avoid redundant grid points.
CONFIGS = (
    (1, 1024),
    (2, 1024),
    (2, 2048),
    (4, 2048),
    (2, 4096),
)


def run_benchmark() -> dict:
    sampler = NativeMacResourceSampler()
    if not sampler.try_acquire_model_lock():
        raise RuntimeError("Shared model-load lock unavailable.")

    results = []
    try:
        for threads, ctx in CONFIGS:
            avail_before = sampler()["system_available_gb"]
            if avail_before is None or avail_before < 2.0 + MEMORY_RESERVE_GB:
                results.append({
                    "threads": threads,
                    "context_tokens": ctx,
                    "skipped": True,
                    "reason": f"Insufficient available memory ({avail_before:.2f} GiB).",
                })
                continue

            client = SandboxedWorkerClient(bundle=DEFAULT_BUNDLE, request_timeout=60.0, idle_timeout=60.0)
            try:
                checks = client.verify_isolation()
                if set(checks) != EXPECTED_CHECKS or any(v != "DENIED" for v in checks.values()):
                    raise RuntimeError(f"Sandbox check failed: {checks}")
                signals = analyze_signals(BENCH_FILE, BENCH_DOC)
                prompt = build_classification_prompt(BENCH_FILE, BENCH_DOC, signals)

                res = client.infer_synthetic(
                    prompt,
                    cpu_threads=threads,
                    context_tokens=ctx,
                    max_generated_tokens=160,
                    gpu_offload_layers=0,
                    defer_idle_unload=True,
                )
                snap = sampler.snapshot(client.pid)
                w = snap.get("worker") or {}
                fp_mib = (w.get("physical_footprint_bytes") or 0) / 1024**2
                rss_mib = (w.get("rss_bytes") or 0) / 1024**2
                avail_during = sampler()["system_available_gb"]
                proposal, source = combine_classification(BENCH_FILE, "txt", BENCH_DOC, signals, res.get("text"))

                # Measure memory fit against candidate budgets (2, 2.5, 3, 4 GiB).
                fits_rss = {f"{b:g}GiB": (rss_mib / 1024.0) <= b for b in (2, 2.5, 3, 4)}
                fits_fp = {f"{b:g}GiB": (fp_mib / 1024.0) <= b for b in (2, 2.5, 3, 4)}
            finally:
                client.close()
                deadline = time.monotonic() + 3.0
                while client.has_live_process and time.monotonic() < deadline:
                    time.sleep(0.01)

            time.sleep(0.2)
            avail_after = sampler()["system_available_gb"]
            results.append({
                "threads": threads,
                "context_tokens": ctx,
                "load_time_ms": round(res["load_time_ms"], 1),
                "inference_time_ms": round(res["inference_time_ms"], 1),
                "prompt_tokens": res["prompt_tokens"],
                "generated_tokens": res["generated_tokens"],
                "tokens_per_second": round(res["tokens_per_second"], 2),
                "cpu_percent": round(res["cpu_percent"], 1),
                "peak_footprint_mib": round(fp_mib, 1),
                "peak_rss_mib": round(rss_mib, 1),
                "avail_before_gib": round(avail_before, 2),
                "avail_during_gib": round(avail_during, 2) if avail_during is not None else None,
                "avail_after_gib": round(avail_after, 2) if avail_after is not None else None,
                "released_mib": round((avail_after - avail_during) * 1024, 1) if (avail_after and avail_during) else None,
                "fits_rss_budget": fits_rss,
                "fits_footprint_budget": fits_fp,
                "classification_ok": (proposal.category == "Finance" and proposal.suggested_folder == "Finance"),
                "source": source,
            })
        return {"configs": results}
    finally:
        sampler.release_model_lock()


if __name__ == "__main__":
    print(json.dumps(run_benchmark(), indent=2))
