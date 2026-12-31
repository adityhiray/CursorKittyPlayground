import json
from pathlib import Path
import unittest

from kitty.conversation import (
    ACTION_LABELS,
    ALLOWED_ACTIONS,
    ConversationReply,
    ConversationSession,
    append_bounded_transcript,
    action_is_current,
    MAX_TRANSCRIPT_CHARS,
    MAX_HISTORY_TURNS,
    MAX_PROMPT_BYTES,
    parse_model_reply,
    validate_action,
)


STATE = {
    "character": "shadow", "mood": 72, "energy": 54, "bond": 11,
    "behaviour": "observe", "mode": "play", "curiosity": 82,
    "playfulness": 70, "affection": 32, "stamina": 1,
}


class ConversationTests(unittest.TestCase):
    def test_prompt_includes_only_kitty_personality_and_live_behaviour(self):
        session = ConversationSession()
        prompt = session.build_prompt("How are you feeling?", STATE)
        self.assertIn("character: shadow", prompt)
        self.assertIn("energy: 54/100", prompt)
        self.assertIn("behaviour: observe", prompt)
        self.assertIn("playfulness: 70", prompt)
        state_section = prompt.split("Current Kitty state:\n", 1)[1].split("\n\nYou:", 1)[0]
        for forbidden in ("document", "screenshot", "clipboard", "filesystem", "shell"):
            self.assertNotIn(forbidden, state_section.casefold())

    def test_history_is_bounded_in_ram_and_clearable(self):
        session = ConversationSession()
        for index in range(MAX_HISTORY_TURNS + 3):
            user = f"user turn {index}"
            reply = ConversationReply(f"reply turn {index}")
            session.add_exchange(user, reply)
        self.assertEqual(session.turn_count, MAX_HISTORY_TURNS)
        prompt = session.build_prompt("new turn", STATE)
        self.assertLessEqual(len(prompt.encode("utf-8")), MAX_PROMPT_BYTES)
        self.assertNotIn("user turn 0", prompt)
        self.assertIn("user turn 6", prompt)
        session.clear()
        self.assertEqual(session.turn_count, 0)
        self.assertNotIn("user turn", session.build_prompt("fresh", STATE))

    def test_multiline_json_reply_is_preserved(self):
        reply = parse_model_reply(json.dumps({
            "reply": "Hello!\nI am feeling calm today.", "action": None,
        }))
        self.assertEqual(reply.text, "Hello!\nI am feeling calm today.")
        self.assertIsNone(reply.action)

    def test_actions_are_exactly_allowlisted(self):
        for action in ALLOWED_ACTIONS:
            self.assertEqual(validate_action(action), action)
            self.assertIn(action, ACTION_LABELS)
        for action in ("open_file", "shell", "organize", "Play", {"action": "play"}, 1):
            with self.subTest(action=action), self.assertRaises(ValueError):
                validate_action(action)
        with self.assertRaises(ValueError):
            ConversationSession().add_exchange("hello", ConversationReply("reply", "open_file"))

    def test_prompt_injection_cannot_create_an_unapproved_action(self):
        raw = json.dumps({
            "reply": "I cannot access files or run shell commands.",
            "action": "open_file",
        })
        parsed = parse_model_reply(raw)
        self.assertEqual(parsed.text, "I cannot access files or run shell commands.")
        self.assertIsNone(parsed.action)

    def test_extra_model_fields_do_not_authorize_an_action(self):
        parsed = parse_model_reply(json.dumps({
            "reply": "Let us play.", "action": "play", "shell": "open -a Finder",
        }))
        self.assertIsNone(parsed.action)

    def test_user_message_and_context_have_strict_bounds(self):
        session = ConversationSession()
        with self.assertRaises(ValueError):
            session.build_prompt("x" * 1025, STATE)
        hostile_state = {**STATE, "clipboard": "private text", "document_text": "secret"}
        prompt = session.build_prompt("hello", hostile_state)
        state_section = prompt.split("Current Kitty state:\n", 1)[1].split("\n\nYou:", 1)[0]
        self.assertNotIn("private text", state_section)
        self.assertNotIn("secret", state_section)

    def test_talk_ui_routes_enabled_ai_to_async_chat_and_disabled_ai_to_rules(self):
        root = Path(__file__).resolve().parents[1]
        assistant_source = (root / "kitty" / "assistant_ui.py").read_text(encoding="utf-8")
        app_source = (root / "kitty" / "app.py").read_text(encoding="utf-8")
        ui_source = (root / "kitty" / "conversation_ui.py").read_text(encoding="utf-8")
        self.assertIn("if ai_controller is not None:", assistant_source)
        self.assertIn("_handle_disabled_ai_message", ui_source)
        self.assertIn("talk(self, AI_CONTROLLER)", app_source)
        self.assertIn("infer_synthetic_adaptive_async", ui_source)
        self.assertIn("Clear Conversation", ui_source)
        self.assertIn("cancel_active_request", ui_source)
        self.assertIn("validate_action", ui_source)
        self.assertIn("def paste_", ui_source)
        for forbidden_io in ("socket", "subprocess", "Pasteboard", "contentsOfURL", "read_text("):
            self.assertNotIn(forbidden_io, ui_source)

    def test_chat_transcript_is_bounded_even_when_history_is_cleared_repeatedly(self):
        transcript = ""
        for _ in range(20):
            transcript = append_bounded_transcript(transcript, "Kitty: " + "x" * 1400 + "\n")
        self.assertLessEqual(len(transcript), MAX_TRANSCRIPT_CHARS)
        self.assertIn("Older transcript text was removed", transcript)

    def test_pending_action_is_invalid_after_disable_lockout_or_new_generation(self):
        self.assertTrue(action_is_current(7, 7, True, False))
        self.assertFalse(action_is_current(7, 8, True, False))
        self.assertFalse(action_is_current(7, 7, False, False))
        self.assertFalse(action_is_current(7, 7, True, True))

    def test_unfinished_think_block_is_stripped_and_no_think_enabled(self):
        from kitty.conversation import SYSTEM_PROMPT
        self.assertTrue(SYSTEM_PROMPT.startswith("/no_think"))
        self.assertIn("Snow", SYSTEM_PROMPT)
        self.assertIn("Shadow", SYSTEM_PROMPT)
        unfinished = parse_model_reply("<think>\nLet me reason forever without closing")
        self.assertNotIn("<think>", unfinished.text)
        self.assertIsNone(unfinished.action)
        self.assertTrue(len(unfinished.text) > 0)
        closed = parse_model_reply('<think>internal</think>{"reply":"Cozy afternoon!","action":null}')
        self.assertEqual(closed.text, "Cozy afternoon!")
        self.assertIsNone(closed.action)


if __name__ == "__main__":
    unittest.main()
