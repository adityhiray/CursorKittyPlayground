"""Native, on-demand local chat UI. Conversation text stays in RAM only."""
import objc
import AppKit as A
from PyObjCTools import AppHelper

from .conversation import (
    ACTION_LABELS, ConversationSession, append_bounded_transcript,
    action_is_current, parse_model_reply, validate_action,
)


class _ChatInputTextView(A.NSTextView):
    """Typed chat only; clipboard paste is disabled in the LLM input field."""

    def paste_(self, sender):
        return None


class _ConversationWindowController(A.NSObject):
    def initWithAppController_aiController_(self, app_controller, ai_controller):
        self = objc.super(_ConversationWindowController, self).init()
        if self is None:
            return None
        self.app_controller = app_controller
        self.ai_controller = ai_controller
        self.session = ConversationSession()
        self.transcript = ""
        self.request_generation = 0
        self.future = None
        self.pending_action = None
        self.pending_action_generation = None
        self.window = None
        self._build_window()
        return self

    @objc.python_method
    def _build_window(self):
        mask = A.NSWindowStyleMaskTitled | A.NSWindowStyleMaskClosable | A.NSWindowStyleMaskResizable
        self.window = A.NSWindow.alloc().initWithContentRect_styleMask_backing_defer_(
            A.NSMakeRect(0, 0, 620, 560), mask, A.NSBackingStoreBuffered, False
        )
        self.window.setTitle_("Talk to Kitty")
        self.window.setMinSize_(A.NSMakeSize(480, 420))
        self.window.setDelegate_(self)

        content = self.window.contentView()
        self.response_scroll = A.NSScrollView.alloc().initWithFrame_(A.NSMakeRect(18, 116, 584, 420))
        self.response_scroll.setAutoresizingMask_(A.NSViewWidthSizable | A.NSViewHeightSizable)
        self.response_scroll.setHasVerticalScroller_(True)
        self.response_scroll.setBorderType_(A.NSBezelBorder)
        self.response_text = A.NSTextView.alloc().initWithFrame_(A.NSMakeRect(0, 0, 568, 400))
        self.response_text.setEditable_(False)
        self.response_text.setSelectable_(True)
        self.response_text.setRichText_(False)
        self.response_scroll.setDocumentView_(self.response_text)
        content.addSubview_(self.response_scroll)

        self.input_scroll = A.NSScrollView.alloc().initWithFrame_(A.NSMakeRect(18, 43, 456, 62))
        self.input_scroll.setAutoresizingMask_(A.NSViewWidthSizable | A.NSViewMinYMargin)
        self.input_scroll.setHasVerticalScroller_(True)
        self.input_scroll.setBorderType_(A.NSBezelBorder)
        self.input_text = _ChatInputTextView.alloc().initWithFrame_(A.NSMakeRect(0, 0, 440, 48))
        self.input_text.setEditable_(True)
        self.input_text.setRichText_(False)
        self.input_scroll.setDocumentView_(self.input_text)
        content.addSubview_(self.input_scroll)

        self.send_button = self._button("Send", A.NSMakeRect(490, 74, 110, 28), "sendMessage:")
        self.send_button.setAutoresizingMask_(A.NSViewMinXMargin | A.NSViewMinYMargin)
        self.cancel_button = self._button("Cancel", A.NSMakeRect(490, 44, 110, 26), "cancelRequest:")
        self.cancel_button.setAutoresizingMask_(A.NSViewMinXMargin | A.NSViewMinYMargin)
        self.cancel_button.setEnabled_(False)
        self.clear_button = self._button("Clear Conversation", A.NSMakeRect(18, 9, 150, 28), "clearConversation:")
        self.clear_button.setAutoresizingMask_(A.NSViewMaxYMargin)
        self.action_button = self._button("No suggested action", A.NSMakeRect(178, 9, 260, 28), "confirmAction:")
        self.action_button.setAutoresizingMask_(A.NSViewMaxYMargin)
        self.action_button.setEnabled_(False)
        self.status_label = A.NSTextField.alloc().initWithFrame_(A.NSMakeRect(448, 12, 150, 22))
        self.status_label.setBezeled_(False)
        self.status_label.setDrawsBackground_(False)
        self.status_label.setEditable_(False)
        self.status_label.setStringValue_(self.ai_controller.model_status)
        self.status_label.setAutoresizingMask_(A.NSViewMinXMargin | A.NSViewMaxYMargin)
        content.addSubview_(self.status_label)

        self._append("Kitty: Hi! What would you like to chat about?\n")
        self._refresh_status()

    @objc.python_method
    def _button(self, title, frame, action):
        button = A.NSButton.alloc().initWithFrame_(frame)
        button.setTitle_(title)
        button.setTarget_(self)
        button.setAction_(action)
        self.window.contentView().addSubview_(button)
        return button

    @objc.python_method
    def _refresh_status(self):
        if not self.ai_controller.config.enabled:
            status = "AI disabled"
        elif self.ai_controller.state.value == "Waiting for resources":
            status = "Waiting for resources…"
        elif getattr(self.ai_controller, "active_profile_name", None):
            status = f"{self.ai_controller.active_profile_name}"
        else:
            status = self.ai_controller.model_status
        self.status_label.setStringValue_(status)
        busy = bool(self.future and not self.future.done())
        self.send_button.setEnabled_(
            self.ai_controller.config.enabled and self.ai_controller.model_installed
            and not self.ai_controller.worker.locked_out and not busy
        )
        self.cancel_button.setEnabled_(busy)

    def cancelRequest_(self, sender):
        self.request_generation += 1
        if self.future is not None and not self.future.done():
            self.ai_controller.cancel_active_request()
        self.input_text.setEditable_(True)
        self._refresh_status()

    @objc.python_method
    def _kitty_state(self):
        brain = self.app_controller.brain
        return {
            "character": brain.character,
            "mood": brain.mood,
            "energy": brain.energy,
            "bond": brain.bond,
            "behaviour": brain.action,
            "mode": self.app_controller.mode,
            "curiosity": brain.curiosity,
            "playfulness": brain.playfulness,
            "affection": brain.affection,
            "stamina": brain.stamina,
        }

    @objc.python_method
    def _append(self, text):
        self.transcript = append_bounded_transcript(self.transcript, text)
        self.response_text.setString_(self.transcript)
        self.response_text.scrollRangeToVisible_(A.NSMakeRange(len(self.transcript), 0))

    def sendMessage_(self, sender):
        if self.future is not None and not self.future.done():
            return
        user_text = str(self.input_text.string()).strip()
        try:
            prompt = self.session.build_prompt(user_text, self._kitty_state())
        except ValueError as exc:
            self._append(f"\nKitty: {exc}\n")
            return
        self.input_text.setString_("")
        self._append(f"\nYou: {user_text}\nKitty: Thinking…\n")
        self.pending_action = None
        self.pending_action_generation = None
        self.action_button.setTitle_("No suggested action")
        self.action_button.setEnabled_(False)
        self.send_button.setEnabled_(False)
        self.input_text.setEditable_(False)
        self.request_generation += 1
        generation = self.request_generation
        ai_generation = self.ai_controller.lifecycle_generation
        self.future = self.ai_controller.infer_synthetic_adaptive_async(
            prompt, mode=self.ai_controller.effective_mode
        )
        self._refresh_status()

        def completed(done):
            AppHelper.callAfter(self._complete_response, generation, ai_generation, user_text, done)

        self.future.add_done_callback(completed)

    def _complete_response(self, generation, ai_generation, user_text, future):
        if (generation != self.request_generation
                or ai_generation != self.ai_controller.lifecycle_generation
                or not self.ai_controller.config.enabled
                or self.ai_controller.worker.locked_out):
            self.pending_action = None
            self.pending_action_generation = None
            self.action_button.setTitle_("No suggested action")
            self.action_button.setEnabled_(False)
            self.input_text.setEditable_(True)
            self._refresh_status()
            return
        try:
            payload = future.result()
            raw_text = payload["result"]["text"] if isinstance(payload, dict) and "result" in payload else payload["text"]
            response = parse_model_reply(raw_text)
            self.session.add_exchange(user_text, response)
            self._append(f"\nKitty: {response.text}\n")
            self.pending_action = response.action
            self.pending_action_generation = ai_generation if response.action is not None else None
            if response.action is not None:
                self.action_button.setTitle_(f"Try: {ACTION_LABELS[response.action]}…")
                self.action_button.setEnabled_(True)
        except Exception as exc:
            self._append(f"\nKitty: I couldn’t complete that reply ({exc}).\n")
        finally:
            self.input_text.setEditable_(True)
            self._refresh_status()

    def clearConversation_(self, sender):
        self.request_generation += 1
        if self.future is not None and not self.future.done():
            self.ai_controller.cancel_active_request()
        self.session.clear()
        self.pending_action = None
        self.pending_action_generation = None
        self.action_button.setTitle_("No suggested action")
        self.action_button.setEnabled_(False)
        self.transcript = "Kitty: Conversation cleared.\n"
        self.response_text.setString_(self.transcript)
        self.input_text.setString_("")
        self.input_text.setEditable_(True)
        self._refresh_status()

    def confirmAction_(self, sender):
        if not action_is_current(
                self.pending_action_generation,
                self.ai_controller.lifecycle_generation,
                self.ai_controller.config.enabled,
                self.ai_controller.worker.locked_out):
            self.pending_action = None
            self.pending_action_generation = None
            self.action_button.setTitle_("No suggested action")
            self.action_button.setEnabled_(False)
            self._refresh_status()
            return
        try:
            action = validate_action(self.pending_action)
        except ValueError:
            return
        if action is None:
            return
        alert = A.NSAlert.alloc().init()
        alert.setMessageText_("Let Kitty do this?")
        alert.setInformativeText_(f"Proposed behaviour: {ACTION_LABELS[action]}")
        alert.addButtonWithTitle_("Do it")
        alert.addButtonWithTitle_("Cancel")
        if alert.runModal() == A.NSAlertFirstButtonReturn:
            self._perform_action(action)

    @objc.python_method
    def _perform_action(self, action):
        if not action_is_current(
                self.pending_action_generation,
                self.ai_controller.lifecycle_generation,
                self.ai_controller.config.enabled,
                self.ai_controller.worker.locked_out):
            self.pending_action = None
            self.pending_action_generation = None
            self.action_button.setTitle_("No suggested action")
            self.action_button.setEnabled_(False)
            self._refresh_status()
            return
        action = validate_action(action)
        host = self.app_controller
        if action in ("play", "pause", "chase"):
            host.chooseMode_(host.mode_items[action])
        elif action == "calm":
            host.calmDown_(None)
        elif action == "switch_shadow":
            host.switch_character("shadow")
        elif action == "switch_snow":
            host.switch_character("snow")
        self._append(f"Kitty: {ACTION_LABELS[action]}.\n")
        self.pending_action = None
        self.pending_action_generation = None
        self.action_button.setTitle_("No suggested action")
        self.action_button.setEnabled_(False)

    def windowWillClose_(self, notification):
        self.request_generation += 1
        if self.future is not None and not self.future.done():
            self.ai_controller.cancel_active_request()


def show_conversation(app_controller, ai_controller):
    current = getattr(app_controller, "_conversation_window_controller", None)
    if current is None or not current.window.isVisible():
        current = _ConversationWindowController.alloc().initWithAppController_aiController_(
            app_controller, ai_controller
        )
        app_controller._conversation_window_controller = current
    app_controller.app.activateIgnoringOtherApps_(True)
    current.window.makeKeyAndOrderFront_(None)
    return current
