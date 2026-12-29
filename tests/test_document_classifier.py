import json
import unittest

from document_assistant.eval_classifier import EVAL_DATASET
from kitty.document_classifier import (
    MAX_PROMPT_BYTES,
    analyze_signals,
    build_classification_prompt,
    combine_classification,
    suggest_safe_filename,
)
from kitty.document_preview import DOCUMENT_PREVIEW_ENABLED


class DocumentClassifierUnitTests(unittest.TestCase):
    def test_personal_document_processing_stays_disabled(self):
        self.assertFalse(DOCUMENT_PREVIEW_ENABLED)

    def test_eval_dataset_is_diverse_and_covers_all_required_types(self):
        self.assertGreaterEqual(len(EVAL_DATASET), 24)
        kinds = {case.kind for case in EVAL_DATASET}
        for required in ("assignment", "research_paper", "invoice", "budget", "cv", "travel", "programming", "misc", "ambiguous_conflict", "ambiguous_sparse"):
            self.assertIn(required, kinds)
        self.assertTrue(any("misleading" in k for k in kinds))
        self.assertTrue(any(case.inadequate_name for case in EVAL_DATASET))

    def test_misleading_filename_does_not_override_content_signals(self):
        sig = analyze_signals(
            "hotel_receipt_2025.txt",
            "Module BIO110 Lab Report Assignment. Complete the hypothesis section, tabulate experiment results, and cite two sources in bibliography.",
        )
        self.assertEqual(sig.top_group, "academic")
        self.assertTrue(sig.filename_misleading)
        self.assertEqual(sig.recommended_category, "Academic")
        self.assertEqual(sig.recommended_folder, "Study / Research")

    def test_conflict_and_sparse_return_needs_review(self):
        conflict_sig = analyze_signals(
            "mixed.txt",
            "Flight DA301 boarding pass and hotel reservation check-in. Invoice #7742 bill to Acme, subtotal 400 EUR, VAT 76 EUR, total due 476 EUR.",
        )
        self.assertTrue(conflict_sig.conflict)
        proposal, src = combine_classification("mixed.txt", "txt", "Flight boarding pass invoice VAT", conflict_sig, None)
        self.assertEqual((proposal.category, proposal.suggested_folder), ("Needs review", "Needs review"))
        self.assertEqual(src, "signals_needs_review")

        sparse_sig = analyze_signals("scan_099.txt", "x9 ?? ---")
        self.assertTrue(sparse_sig.insufficient)
        proposal2, _ = combine_classification("scan_099.txt", "txt", "x9 ?? ---", sparse_sig, None)
        self.assertEqual(proposal2.category, "Needs review")

    def test_prompt_is_bounded_and_includes_definitions_and_no_think(self):
        prompt = build_classification_prompt("scan_01.txt", "A" * 10000)
        self.assertLessEqual(len(prompt.encode("utf-8")), MAX_PROMPT_BYTES)
        self.assertTrue(prompt.startswith("/no_think"))
        self.assertIn("Needs review", prompt)
        self.assertIn("UNTRUSTED DATA", prompt)

    def test_hybrid_overrides_conservative_other_when_signal_is_strong(self):
        text = "Invoice #5009 Bill to Acme. Subtotal 80 EUR, VAT 15.20 EUR, Total due 95.20 EUR."
        sig = analyze_signals("scan_01.txt", text)
        raw = json.dumps({
            "summary": "Invoice #5009 for 95.20 EUR",
            "category": "Other",
            "suggested_filename": "invoice_5009_acme.txt",
            "suggested_folder": "Other",
        })
        proposal, source = combine_classification("scan_01.txt", "txt", text, sig, raw)
        self.assertEqual((proposal.category, proposal.suggested_folder), ("Finance", "Finance"))
        self.assertEqual(proposal.suggested_filename, "invoice_5009_acme.txt")
        self.assertEqual(source, "hybrid_signal_override")

    def test_filename_suggestion_preserves_extension_and_improves_generic_name(self):
        sig = analyze_signals("scan_014.csv", "item,amount\nNotebook,12\nbudget expense")
        name = suggest_safe_filename("scan_014.csv", "csv", "q2_expense_budget.csv", sig, "Finance")
        self.assertEqual(name, "q2_expense_budget.csv")
        fallback = suggest_safe_filename("scan_014.csv", "csv", "../evil.txt", sig, "Finance")
        self.assertTrue(fallback.endswith(".csv"))
        self.assertNotIn("/", fallback)
        self.assertNotIn("..", fallback)

    def test_malformed_llm_falls_back_safely(self):
        sig = analyze_signals("scan_01.txt", "x9 ??")
        proposal, source = combine_classification("scan_01.txt", "txt", "x9 ??", sig, "not json at all")
        self.assertEqual(proposal.category, "Needs review")
        self.assertEqual(source, "signals_needs_review")

    def test_keyword_first_mode_gating_and_misleading_biology_notes(self):
        from kitty.document_classifier import should_invoke_llm
        strong = analyze_signals(
            "cs201_assignment_4.txt",
            "CS201 homework assignment. Professor Lin. Due date Friday. Submit lab report with grading rubric.",
        )
        self.assertFalse(strong.filenameMisleading if hasattr(strong, "filenameMisleading") else strong.filename_misleading)
        self.assertFalse(should_invoke_llm(strong, mode="Fast"))
        self.assertFalse(should_invoke_llm(strong, mode="Smart"))
        self.assertTrue(should_invoke_llm(strong, mode="Smart", request_summary=True))
        self.assertTrue(should_invoke_llm(strong, mode="Deep"))

        misleading = analyze_signals(
            "biology_notes.csv",
            "line_item,budget,expense,balance_due\nOffice supplies,500,420,80\nQuarterly forecast fiscal year ledger\n",
        )
        self.assertTrue(misleading.filename_misleading)
        self.assertEqual(misleading.top_group, "finance")
        self.assertTrue(should_invoke_llm(misleading, mode="Smart"))

        weak = analyze_signals(
            "quarterly_note.txt",
            "Please keep track of the money we spent on office supplies and our planned spending cap for next quarter so the team stays solvent.",
        )
        self.assertIsNone(weak.strong_match)
        self.assertFalse(should_invoke_llm(weak, mode="Fast"))
        # Smart mode invokes LLM when strong_match is absent unless marked insufficient.
        self.assertEqual(should_invoke_llm(weak, mode="Smart"), not weak.insufficient)

        conflict = analyze_signals(
            "mixed_bundle.txt",
            "Flight DA301 boarding pass and hotel reservation check-in. Invoice #7742 bill to Acme, subtotal 400 EUR, VAT 76 EUR, total due 476 EUR.",
        )
        self.assertTrue(conflict.conflict)
        self.assertFalse(should_invoke_llm(conflict, mode="Fast"))
        self.assertFalse(should_invoke_llm(conflict, mode="Smart"))
        self.assertFalse(should_invoke_llm(conflict, mode="Deep"))

    def test_classify_with_worker_cannot_bypass_mode_gating(self):
        from kitty.document_classifier import classify_with_worker
        calls = []
        class SpyWorker:
            def infer_synthetic(self, prompt, **_kwargs):
                calls.append(prompt)
                return {"text": json.dumps({
                    "summary": "Synthetic quarterly spending note",
                    "category": "Finance",
                    "suggested_filename": "quarterly_note.txt",
                    "suggested_folder": "Finance",
                })}
        spy = SpyWorker()
        strong_text = "CS201 homework assignment. Professor Lin. Due date Friday. Submit lab report with grading rubric."

        # Fast mode NEVER calls the worker.
        _, _, _, res_fast = classify_with_worker(spy, "cs201_assignment_4.txt", "txt", strong_text, mode="Fast")
        self.assertIsNone(res_fast)
        self.assertEqual(calls, [])

        # Smart mode skips the worker for strong deterministic document with meaningful name.
        _, _, _, res_smart = classify_with_worker(spy, "cs201_assignment_4.txt", "txt", strong_text, mode="Smart")
        self.assertIsNone(res_smart)
        self.assertEqual(calls, [])

        # Conflicting document NEVER calls the worker even in Deep mode.
        conflict_text = "Flight DA301 boarding pass and hotel reservation check-in. Invoice #7742 bill to Acme, subtotal 400 EUR, VAT 76 EUR, total due 476 EUR."
        prop_c, _, _, res_c = classify_with_worker(spy, "mixed_bundle.txt", "txt", conflict_text, mode="Deep")
        self.assertEqual(prop_c.category, "Needs review")
        self.assertIsNone(res_c)
        self.assertEqual(calls, [])

        # Invalid mode raises ValueError instead of falling through.
        with self.assertRaises(ValueError):
            classify_with_worker(spy, "cs201_assignment_4.txt", "txt", strong_text, mode="InvalidMode")
        self.assertEqual(calls, [])

        # Smart mode DOES invoke the worker for weak semantic prose, and requires explicit review.
        weak_text = "Please keep track of the money we spent on office supplies and our planned spending cap for next quarter so the team stays solvent."
        prop_w, src_w, _, res_w = classify_with_worker(spy, "quarterly_note.txt", "txt", weak_text, mode="Smart")
        self.assertEqual(prop_w.category, "Needs review")
        self.assertEqual(src_w, "weak_evidence_needs_review")
        self.assertIn("Finance", prop_w.summary)
        self.assertEqual(prop_w.suggested_filename, "quarterly_note.txt")
        self.assertIsNotNone(res_w)
        self.assertEqual(len(calls), 1)

        # Smart mode DOES invoke the worker when request_summary=True.
        classify_with_worker(spy, "cs201_assignment_4.txt", "txt", strong_text, mode="Smart", request_summary=True)
        self.assertEqual(len(calls), 2)


if __name__ == "__main__":
    unittest.main()
