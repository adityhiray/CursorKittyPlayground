"""Evaluate Fast, Smart (default), and Deep Analysis modes on indirect semantic documents.

Includes documents with indirect wording and weak/no explicit keywords where
semantic LLM classification adds real value, plus strong-keyword documents
where Smart mode skips the LLM entirely to save RAM and latency.
"""
from dataclasses import dataclass
import json
from pathlib import Path
import re
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from kitty.ai_controller import MEMORY_RESERVE_GB
from kitty.ai_macos import NativeMacResourceSampler
from kitty.ai_worker import DEFAULT_BUNDLE, EXPECTED_CHECKS, SandboxedWorkerClient
from kitty.document_classifier import (
    analyze_signals,
    build_classification_prompt,
    combine_classification,
    should_invoke_llm,
)


@dataclass(frozen=True)
class SemanticCase:
    id: str
    kind: str
    filename: str
    extension: str
    text: str
    expected_category: str
    expected_folder: str


SEMANTIC_DATASET: tuple[SemanticCase, ...] = (
    # Strong deterministic cases (Smart mode should skip LLM!)
    SemanticCase(
        "s_strong_acad", "strong_academic", "cs201_assignment_4.txt", "txt",
        "CS201 homework assignment. Professor Lin. Due date Friday. Submit lab report with grading rubric.",
        "Academic", "Study / Research",
    ),
    SemanticCase(
        "s_strong_fin", "strong_finance", "invoice_2026_091.txt", "txt",
        "Invoice #2026-091. Bill to Demo Corp. Subtotal 300 EUR, VAT 19%, total due 357 EUR. Payment due in 14 days.",
        "Finance", "Finance",
    ),
    SemanticCase(
        "s_strong_trv", "strong_travel", "munich_flight_itinerary.txt", "txt",
        "Flight DA204 departure 08:30 Munich Airport gate A14. Hotel reservation check-in confirmed. PNR X9K2L.",
        "Travel", "Travel",
    ),
    SemanticCase(
        "s_strong_dev", "strong_dev", "python_caching_notes.txt", "txt",
        "Debugging Python API endpoint latency. Refactored function caching with hash map and added unit test before git commit.",
        "Work", "Work",
    ),
    # Misleading filename with strong content (Smart mode invokes LLM for rename!)
    SemanticCase(
        "s_mislead_bio", "misleading_csv", "biology_notes.csv", "csv",
        "line_item,budget,expense,balance_due\nOffice supplies,500,420,80\nQuarterly forecast fiscal year ledger\n",
        "Finance", "Finance",
    ),
    # Indirect semantic wording / weak keyword signals (Smart mode invokes LLM!)
    SemanticCase(
        "s_ind_fin", "indirect_finance", "quarterly_note.txt", "txt",
        "Please keep track of the money we spent on office supplies and our planned spending cap for next quarter so the team stays solvent.",
        "Finance", "Finance",
    ),
    SemanticCase(
        "s_ind_trv", "indirect_travel", "weekend_plan.txt", "txt",
        "We fly out Friday morning from terminal two, drop our bags at the downtown inn, and take the express rail back Sunday evening.",
        "Travel", "Travel",
    ),
    SemanticCase(
        "s_ind_acad", "indirect_academic", "friday_draft.txt", "txt",
        "Our advisor reviewed the thesis outline and asked us to tighten the experimental section and double-check all references before defense.",
        "Academic", "Study / Research",
    ),
    SemanticCase(
        "s_ind_dev", "indirect_dev", "service_note.txt", "txt",
        "The web backend started dropping connections under load after Tuesday's rollout. We rolled back the container image and added retry backoff.",
        "Work", "Work",
    ),
    SemanticCase(
        "s_ind_misc", "indirect_misc", "sunday_ideas.txt", "txt",
        "Warm up the cast-iron skillet, whisk eggs with milk and vanilla, ladle batter evenly, and flip when golden brown.",
        "Other", "Other",
    ),
    # Conflict / sparse (all modes route to Needs review without loading LLM)
    SemanticCase(
        "s_conflict", "conflict", "mixed_bundle.txt", "txt",
        "Flight DA301 boarding pass and hotel reservation check-in. Invoice #7742 bill to Acme, subtotal 400 EUR, VAT 76 EUR, total due 476 EUR.",
        "Needs review", "Needs review",
    ),
    SemanticCase(
        "s_sparse", "sparse", "scan_099.txt", "txt",
        "x9 ?? ---",
        "Needs review", "Needs review",
    ),
)


def run_mode_comparison() -> dict:
    sampler = NativeMacResourceSampler()
    available = sampler()["system_available_gb"]
    required = 3.0 + MEMORY_RESERVE_GB
    if available is None or available < required:
        raise RuntimeError(f"Unmet memory precondition: {available:.2f} GiB < {required:.2f} GiB.")
    if not sampler.try_acquire_model_lock():
        raise RuntimeError("Shared model-load lock unavailable.")

    client = SandboxedWorkerClient(bundle=DEFAULT_BUNDLE, request_timeout=60.0, idle_timeout=60.0)
    peak_fp = 0
    peak_rss = 0
    try:
        checks = client.verify_isolation()
        if set(checks) != EXPECTED_CHECKS or any(v != "DENIED" for v in checks.values()):
            raise RuntimeError(f"Isolation failed: {checks}")

        # Precompute LLM responses once per case for fair mode comparison.
        llm_cache: dict[str, tuple[str, float, float]] = {}
        mode_results = {}

        for mode in ("Fast", "Smart", "Deep"):
            correct = 0
            llm_calls = 0
            total_ms = 0.0
            rows = []
            for case in SEMANTIC_DATASET:
                t0 = time.monotonic()
                signals = analyze_signals(case.filename, case.text)
                use_llm = should_invoke_llm(signals, mode=mode, request_summary=False)
                raw = None
                if use_llm:
                    llm_calls += 1
                    if case.id not in llm_cache:
                        prompt = build_classification_prompt(case.filename, case.text, signals)
                        res = client.infer_synthetic(
                            prompt,
                            cpu_threads=2,
                            context_tokens=2048,
                            max_generated_tokens=320,
                            gpu_offload_layers=0,
                            defer_idle_unload=True,
                        )
                        snap = sampler.snapshot(client.pid)
                        w = snap.get("worker") or {}
                        peak_fp = max(peak_fp, w.get("physical_footprint_bytes") or 0)
                        peak_rss = max(peak_rss, w.get("rss_bytes") or 0)
                        llm_cache[case.id] = (res["text"], res["inference_time_ms"], res["cpu_percent"])
                    raw, infer_ms, _cpu = llm_cache[case.id]
                    total_ms += (time.monotonic() - t0) * 1000.0 + infer_ms
                else:
                    total_ms += (time.monotonic() - t0) * 1000.0

                proposal, source = combine_classification(case.filename, case.extension, case.text, signals, raw)
                ok = (proposal.category == case.expected_category and proposal.suggested_folder == case.expected_folder)
                if ok:
                    correct += 1
                rows.append({
                    "id": case.id,
                    "llm_used": use_llm,
                    "expected": f"{case.expected_category}/{case.expected_folder}",
                    "got": f"{proposal.category}/{proposal.suggested_folder}",
                    "ok": ok,
                    "source": source,
                    "filename_misleading": signals.filename_misleading,
                    "suggested_file": proposal.suggested_filename,
                })

            n = len(SEMANTIC_DATASET)
            mode_results[mode] = {
                "accuracy_pct": round(correct / n * 100, 1),
                "correct": f"{correct}/{n}",
                "llm_activation_pct": round(llm_calls / n * 100, 1),
                "llm_calls": f"{llm_calls}/{n}",
                "avg_latency_ms": round(total_ms / n, 1),
                "rows": rows,
            }

        return {
            "count": len(SEMANTIC_DATASET),
            "modes": mode_results,
            "peak_worker_footprint_mib": round(peak_fp / 1024**2, 1),
            "peak_worker_rss_mib": round(peak_rss / 1024**2, 1),
        }
    finally:
        client.close()
        deadline = time.monotonic() + 3.0
        while client.has_live_process and time.monotonic() < deadline:
            time.sleep(0.01)
        sampler.release_model_lock()


if __name__ == "__main__":
    print(json.dumps(run_mode_comparison(), indent=2))
