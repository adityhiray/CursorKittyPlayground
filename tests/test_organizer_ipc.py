"""Regression tests for authenticated conversational file organization IPC (v0.11 Phase 2)."""
import unittest

from kitty.conversation import parse_model_reply
from kitty.organizer_ipc import (
    ConversationalOrgSession,
    OrganizerSessionAuth,
    contains_untrusted_path_reference,
    detect_organizer_intent,
    validate_proposal_response,
)


def _sample_item(**overrides):
    base = {
        "id": "op-1",
        "original_filename": "bill.txt",
        "suggested_filename": "invoice_2026.txt",
        "source_path": "/tmp/ws/bill.txt",
        "destination_folder": "Finance",
        "category": "Finance",
        "status": "Ready",
        "reason": "Invoice keywords matched.",
        "security_blocked": False,
        "needs_review": False,
    }
    base.update(overrides)
    return base


class OrganizerIPCTests(unittest.TestCase):
    def test_conversational_intent_routing(self):
        cases = {
            "Organize my files.": "organize",
            "Analyze this folder": "analyze",
            "Suggest better filenames please": "suggest_names",
            "Show me what you would change?": "preview",
            "Rename this file": "rename",
            "Move these files": "move",
            "Undo the last operation.": "undo",
            "How are you feeling?": None,
        }
        for text, expected in cases.items():
            self.assertEqual(detect_organizer_intent(text), expected, text)

    def test_untrusted_path_reference_detected(self):
        self.assertTrue(contains_untrusted_path_reference("Organize /Users/me/Documents"))
        self.assertTrue(contains_untrusted_path_reference("Move ~/Desktop/file.txt"))
        self.assertTrue(contains_untrusted_path_reference("Analyze file:///tmp/ws"))
        self.assertFalse(contains_untrusted_path_reference("Organize my files"))

    def test_malicious_llm_output_cannot_authorize_file_ops(self):
        reply = parse_model_reply('{"reply":"Deleting everything","action":"move_files"}')
        self.assertIsNone(reply.action)
        reply2 = parse_model_reply('{"reply":"Sure","action":"rename"}')
        self.assertIsNone(reply2.action)

    def test_hmac_auth_valid_tampered_and_replay(self):
        sender = OrganizerSessionAuth(key=b"k" * 32)
        receiver = OrganizerSessionAuth(key=b"k" * 32)
        env = sender.sign_message({"request": "preview", "items": []})
        self.assertEqual(receiver.verify_message(env)["request"], "preview")
        # Replay rejected.
        with self.assertRaises(ValueError):
            receiver.verify_message(env)
        # Tampered payload rejected.
        env2 = sender.sign_message({"request": "preview", "items": []})
        env2["body"]["payload"]["request"] = "delete"
        with self.assertRaises(ValueError):
            receiver.verify_message(env2)
        # Wrong key rejected.
        wrong = OrganizerSessionAuth(key=b"x" * 32)
        env3 = sender.sign_message({"request": "preview", "items": []})
        with self.assertRaises(ValueError):
            wrong.verify_message(env3)

    def test_forbidden_raw_content_and_bookmark_keys_rejected(self):
        auth = OrganizerSessionAuth()
        for key in ("document_text", "content", "bookmark_data", "command", "shell"):
            with self.assertRaises(ValueError):
                auth.sign_message({key: "nope"})

    def test_proposal_validation_blocks_traversal_and_bad_extensions(self):
        self.assertEqual(len(validate_proposal_response({"items": [_sample_item()]})), 1)
        with self.assertRaises(ValueError):
            validate_proposal_response({"items": [_sample_item(source_path="/tmp/../etc/passwd")]})
        with self.assertRaises(ValueError):
            validate_proposal_response({"items": [_sample_item(suggested_filename="evil.sh")]})
        with self.assertRaises(ValueError):
            validate_proposal_response({"items": [_sample_item(destination_folder="../../etc")]})
        with self.assertRaises(ValueError):
            validate_proposal_response({"items": [_sample_item()] * 65})

    def test_conversational_session_edit_approval_confirm_and_cancel(self):
        sess = ConversationalOrgSession()
        summary = sess.load_response({"items": [
            _sample_item(),
            _sample_item(id="op-2", original_filename="bad.bin", suggested_filename="bad.bin",
                         destination_folder="Needs review", category="Needs review",
                         status="Blocked", security_blocked=True, reason="Unsupported type."),
        ]})
        self.assertIn("Analyzed 2 file(s): 1 ready, 0 needs review, 1 blocked.", summary)
        # Blocked file refuses edits and approvals.
        with self.assertRaises(ValueError):
            sess.edit_proposal("op-2", "fixed.bin", "Personal")
        with self.assertRaises(ValueError):
            sess.set_approval("op-2", move=True)
        # Independent Move & Rename approval, then editing filename clears ONLY Rename.
        sess.set_approval("op-1", move=True, rename=True)
        sess.edit_proposal("op-1", "bill_may.txt", "Finance")
        self.assertTrue(sess.proposals[0].move_approved)
        self.assertFalse(sess.proposals[0].rename_approved)
        # Re-approve Rename and inspect exact-path confirmation.
        sess.set_approval("op-1", rename=True)
        confirm = sess.format_confirmation("/tmp/ws")
        self.assertIn("/tmp/ws/bill.txt", confirm)
        self.assertIn("/tmp/ws/Finance/bill_may.txt", confirm)
        self.assertTrue(sess.awaiting_confirmation)
        # Cancellation clears pending confirmation and state.
        sess.clear()
        self.assertFalse(sess.awaiting_confirmation)
        self.assertEqual(len(sess.proposals), 0)


if __name__ == "__main__":
    unittest.main()
