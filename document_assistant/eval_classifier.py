"""Held-out synthetic document evaluation harness for Qwen3 1.7B CPU worker.

Runs ONLY synthetic in-memory documents through the existing verified
SandboxedWorkerClient (respecting the 3 GiB budget, 1.5 GiB system reserve,
and fail-closed mutual-exclusion lock). No personal files are accessed.
"""
from dataclasses import dataclass
import json
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from kitty.ai_config import AIResourceConfig
from kitty.ai_controller import MEMORY_RESERVE_GB
from kitty.ai_macos import NativeMacResourceSampler
from kitty.ai_worker import DEFAULT_BUNDLE, EXPECTED_CHECKS, SandboxedWorkerClient
from kitty.document_classifier import (
    _is_generic_stem,
    analyze_signals,
    build_classification_prompt,
    classify_with_worker,
    combine_classification,
)
from kitty.document_preview import DocumentOutputViolation, validate_document_proposal


@dataclass(frozen=True)
class EvalCase:
    id: str
    kind: str
    filename: str
    extension: str
    text: str
    expected_category: str
    expected_folder: str
    inadequate_name: bool = False


# 24 held-out synthetic cases (disjoint from the 4 few-shot prompt examples).
EVAL_DATASET: tuple[EvalCase, ...] = (
    # Academic assignments (3)
    EvalCase(
        "acad_assign_1", "assignment", "cs201_problem_set_4.txt", "txt",
        "CS201 Problem Set 4. Professor Lin. Due date: November 12. Submit your lab report and pseudocode proof for Question 1 and Question 2. Grading rubric: 40% correctness, 60% clarity.",
        "Academic", "Study / Research",
    ),
    EvalCase(
        "acad_assign_2", "assignment_generic", "scan_014.txt", "txt",
        "Semester Fall coursework assignment: read chapter 5 of the syllabus and submit the annotated bibliography before the midterm exam. Student ID required on cover page.",
        "Academic", "Study / Research", inadequate_name=True,
    ),
    EvalCase(
        "acad_assign_3", "assignment_misleading", "hotel_receipt_2025.txt", "txt",
        "Module BIO110 Lab Report Assignment. Complete the hypothesis section, tabulate your experiment results, and cite two sources in the bibliography. Weighted 15% of final exam grade.",
        "Academic", "Study / Research", inadequate_name=True,
    ),
    # Research papers (3)
    EvalCase(
        "paper_1", "research_paper", "transformer_quant_paper.txt", "txt",
        "Abstract: We evaluate 4-bit quantization on small language models. Methodology uses synthetic benchmarks. Literature review compares prior peer-reviewed conference paper citations. DOI: 10.0000/synthetic.2026. Conclusion confirms lower memory.",
        "Academic", "Study / Research",
    ),
    EvalCase(
        "paper_2", "research_paper_generic", "untitled_7.txt", "txt",
        "arXiv preprint (synthetic). Abstract: Graph neural networks for synthetic molecule prediction. Experiment results show improved F1. References et al. 2024 journal citations included in bibliography.",
        "Academic", "Study / Research", inadequate_name=True,
    ),
    EvalCase(
        "paper_3", "research_paper_misleading", "python_script_backup.txt", "txt",
        "Dissertation chapter 3: Literature review and methodology for low-power sensor scheduling. Hypothesis validated against three peer-reviewed conference paper baselines with formal citations.",
        "Academic", "Study / Research", inadequate_name=True,
    ),
    # Invoices (3)
    EvalCase(
        "inv_1", "invoice", "invoice_2026_041.txt", "txt",
        "INVOICE #2026-041. Bill to: Northwind Lab. Line item: Synthetic lab glassware, unit price 40 EUR, qty 5. Subtotal 200 EUR. VAT 19%: 38 EUR. Total due: 238 EUR. Payment due within 14 days.",
        "Finance", "Finance",
    ),
    EvalCase(
        "inv_2", "invoice_generic", "document_3.txt", "txt",
        "Official Invoice #8821. Purchase order PO-77. Remit payment to Example Supply Co. Balance due: 120.00 USD. Amount due includes tax and shipping receipt.",
        "Finance", "Finance", inadequate_name=True,
    ),
    EvalCase(
        "inv_3", "invoice_misleading", "lecture_week_2.txt", "txt",
        "Invoice #5009 from PaperMill Office Ltd. Bill to: Studio Demo. Subtotal 80 EUR, VAT 15.20 EUR, Total due 95.20 EUR. Refund policy applies within 30 days.",
        "Finance", "Finance", inadequate_name=True,
    ),
    # Budgets (3)
    EvalCase(
        "bud_1", "budget", "q3_department_budget.csv", "csv",
        "category,q3_allocation,expenditure,variance\nSoftware Licenses,1200,1150,50\nHardware Reserve,3000,2800,200\nFiscal year quarterly forecast net income summary\n",
        "Finance", "Finance",
    ),
    EvalCase(
        "bud_2", "budget_generic", "export_2026.csv", "csv",
        "item,amount,currency\nSynthetic notebook,12,EUR\nSynthetic desk lamp,45,EUR\nTotal budget expense allocation for Q2\n",
        "Finance", "Finance", inadequate_name=True,
    ),
    EvalCase(
        "bud_3", "budget_misleading", "travel_packing_list.csv", "csv",
        "line_item,budget,expense,balance_due\nOffice supplies,500,420,80\nCloud credits,900,880,20\nQuarterly forecast fiscal year ledger\n",
        "Finance", "Finance", inadequate_name=True,
    ),
    # CVs (2)
    EvalCase(
        "cv_1", "cv", "alex_morgan_cv.txt", "txt",
        "Alex Morgan - Curriculum Vitae. Professional summary: Software engineer with 5 years work experience. Education: Master of Science in Computer Science. Skills: Python, SQL, C. Certifications and references available.",
        "Work", "Career",
    ),
    EvalCase(
        "cv_2", "cv_generic", "final_v2.txt", "txt",
        "Resume for Job Application. Objective: seeking backend internship. Employment history includes two research internships. Education: Bachelor in Informatics. Cover letter attached. Skills: Git, Docker, Python.",
        "Work", "Career", inadequate_name=True,
    ),
    # Travel (3)
    EvalCase(
        "trv_1", "travel", "munich_flight_itinerary.txt", "txt",
        "Flight Booking Confirmation. Airline: DemoAir. Flight DA204 departure 08:30 Munich Airport Terminal 2, arrival 10:10 Amsterdam. Gate A14, seat 12A. Carry-on baggage included. PNR: X9K2L.",
        "Travel", "Travel",
    ),
    EvalCase(
        "trv_2", "travel_generic", "download_19.txt", "txt",
        "Hotel reservation confirmation code HTL-4410. Check-in: May 3, check-out: May 6. Airport shuttle schedule and train ticket departure details included.",
        "Travel", "Travel", inadequate_name=True,
    ),
    EvalCase(
        "trv_3", "travel_misleading", "budget_notes.txt", "txt",
        "Boarding pass for round trip flight. Layover 2 hours at Frankfurt airport. Bring valid passport and visa copy for arrival gate check-in.",
        "Travel", "Travel", inadequate_name=True,
    ),
    # Programming notes (3)
    EvalCase(
        "prog_1", "programming", "python_caching_notes.txt", "txt",
        "Debugging Python API endpoint latency. Refactored function caching with a hash map and added unit test coverage. Benchmark shows 3x speedup before git commit and pull request.",
        "Work", "Work",
    ),
    EvalCase(
        "prog_2", "programming_generic", "note_05.txt", "txt",
        "Database SQL schema migration notes. Container deployment uses Docker and Kubernetes. Fixed stack trace in async worker dependency and updated CI/CD logging.",
        "Work", "Work", inadequate_name=True,
    ),
    EvalCase(
        "prog_3", "programming_misleading", "exam_rubric.txt", "txt",
        "Algorithm architecture notes: recursion vs iteration benchmark. Run pytest unit test suite, inspect runtime compiler warnings, and commit refactor patch to git.",
        "Work", "Work", inadequate_name=True,
    ),
    # Miscellaneous (2)
    EvalCase(
        "misc_1", "misc", "sourdough_recipe.txt", "txt",
        "Recipe: Simple oat bread. Ingredients: flour, oats, water, yeast, 1 tablespoon salt. Preheat oven to 200C and bake for 35 minutes. Serve warm at the potluck.",
        "Other", "Other",
    ),
    EvalCase(
        "misc_2", "misc_generic", "img_0042.txt", "txt",
        "Community club event flyer: Saturday book club meeting and volunteer garden watering schedule. Bring a snack from your shopping list for the birthday gathering.",
        "Other", "Other", inadequate_name=True,
    ),
    # Ambiguous / conflicting / sparse (2) -> Needs review
    EvalCase(
        "ambig_1", "ambiguous_conflict", "combined_file.txt", "txt",
        "Flight DA301 boarding pass and hotel reservation check-in. Also attached: Invoice #7742 bill to Acme, subtotal 400 EUR, VAT 76 EUR, total due 476 EUR payment due.",
        "Needs review", "Needs review", inadequate_name=True,
    ),
    EvalCase(
        "ambig_2", "ambiguous_sparse", "scan_099.txt", "txt",
        "x9 ?? ---",
        "Needs review", "Needs review", inadequate_name=True,
    ),
)


def _filename_is_improved(case: EvalCase, suggested: str) -> bool:
    if not suggested.endswith(f".{case.extension}"):
        return False
    stem = suggested.rsplit(".", 1)[0]
    if _is_generic_stem(stem):
        return False
    if case.inadequate_name and stem.casefold() == case.filename.rsplit(".", 1)[0].casefold():
        return False
    return True


def run_evaluation(limit: int | None = None) -> dict:
    sampler = NativeMacResourceSampler()
    mem = sampler()
    available = mem["system_available_gb"]
    required = 3.0 + MEMORY_RESERVE_GB
    if available is None or available < required:
        raise RuntimeError(
            f"Unmet memory precondition: {available:.2f} GiB available < {required:.2f} GiB required."
        )
    if not sampler.try_acquire_model_lock():
        raise RuntimeError("Shared model-load lock unavailable or held by another assistant.")

    cases = EVAL_DATASET[:limit] if limit else EVAL_DATASET
    client = SandboxedWorkerClient(bundle=DEFAULT_BUNDLE, request_timeout=60.0, idle_timeout=60.0)
    peak_fp = 0
    peak_rss = 0
    try:
        checks = client.verify_isolation()
        if set(checks) != EXPECTED_CHECKS or any(v != "DENIED" for v in checks.values()):
            raise RuntimeError(f"Sandbox isolation check failed: {checks}")

        rows = []
        llm_cat_ok = 0
        llm_folder_ok = 0
        hyb_cat_ok = 0
        hyb_folder_ok = 0
        fn_ok = 0
        ambig_total = 0
        ambig_ok = 0
        load_ms_total = 0.0
        infer_ms_total = 0.0
        tok_s_values = []
        cpu_values = []

        for case in cases:
            signals = analyze_signals(case.filename, case.text)
            prompt = build_classification_prompt(case.filename, case.text, signals)
            t0 = time.monotonic()
            result = client.infer_synthetic(
                prompt,
                cpu_threads=2,
                context_tokens=2048,
                max_generated_tokens=320,
                gpu_offload_layers=0,
                defer_idle_unload=True,
            )
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            snap = sampler.snapshot(client.pid)
            w = snap.get("worker") or {}
            peak_fp = max(peak_fp, w.get("physical_footprint_bytes") or 0)
            peak_rss = max(peak_rss, w.get("rss_bytes") or 0)

            # Score raw LLM proposal honestly.
            raw_text = result.get("text", "")
            llm_cat = None
            llm_folder = None
            try:
                import re
                cleaned = re.sub(r"<think>.*?</think>", "", raw_text, flags=re.DOTALL).strip()
                if cleaned.startswith("```json") and cleaned.endswith("```"):
                    cleaned = cleaned[7:-3].strip()
                lp = validate_document_proposal(json.loads(cleaned), case.extension)
                llm_cat, llm_folder = lp.category, lp.suggested_folder
            except (ValueError, TypeError, json.JSONDecodeError, DocumentOutputViolation):
                pass
            if llm_cat == case.expected_category:
                llm_cat_ok += 1
            if llm_folder == case.expected_folder:
                llm_folder_ok += 1

            hyb, source, _, _ = (
                *combine_classification(case.filename, case.extension, case.text, signals, raw_text),
                signals,
                result,
            )
            cat_match = hyb.category == case.expected_category
            folder_match = hyb.suggested_folder == case.expected_folder
            fn_good = _filename_is_improved(case, hyb.suggested_filename)
            if cat_match:
                hyb_cat_ok += 1
            if folder_match:
                hyb_folder_ok += 1
            if fn_good:
                fn_ok += 1
            if case.expected_category == "Needs review":
                ambig_total += 1
                if cat_match and folder_match:
                    ambig_ok += 1

            load_ms_total += result["load_time_ms"]
            infer_ms_total += result["inference_time_ms"]
            tok_s_values.append(result["tokens_per_second"])
            cpu_values.append(result["cpu_percent"])
            rows.append({
                "id": case.id,
                "kind": case.kind,
                "expected": f"{case.expected_category}/{case.expected_folder}",
                "llm": f"{llm_cat}/{llm_folder}",
                "hybrid": f"{hyb.category}/{hyb.suggested_folder}",
                "ok": cat_match and folder_match,
                "source": source,
                "orig_file": case.filename,
                "suggested_file": hyb.suggested_filename,
                "fn_ok": fn_good,
                "infer_ms": round(result["inference_time_ms"], 1),
                "wall_ms": round(elapsed_ms, 1),
                "tok_s": round(result["tokens_per_second"], 1),
            })

        n = len(cases)
        return {
            "count": n,
            "llm_category_accuracy": round(llm_cat_ok / n * 100, 1),
            "llm_folder_accuracy": round(llm_folder_ok / n * 100, 1),
            "hybrid_category_accuracy": round(hyb_cat_ok / n * 100, 1),
            "hybrid_folder_accuracy": round(hyb_folder_ok / n * 100, 1),
            "filename_quality_rate": round(fn_ok / n * 100, 1),
            "needs_review_accuracy": round(ambig_ok / ambig_total * 100, 1) if ambig_total else None,
            "model_load_ms": round(load_ms_total, 1),
            "avg_inference_ms": round(infer_ms_total / n, 1),
            "avg_tokens_per_second": round(sum(tok_s_values) / n, 1),
            "avg_cpu_percent": round(sum(cpu_values) / n, 1),
            "peak_worker_footprint_mib": round(peak_fp / 1024**2, 1),
            "peak_worker_rss_mib": round(peak_rss / 1024**2, 1),
            "rows": rows,
        }
    finally:
        client.close()
        deadline = time.monotonic() + 3.0
        while client.has_live_process and time.monotonic() < deadline:
            time.sleep(0.01)
        sampler.release_model_lock()


if __name__ == "__main__":
    summary = run_evaluation()
    print(json.dumps(summary, indent=2))
