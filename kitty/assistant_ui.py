"""Native, user-initiated UI for the bounded local assistant (with Browse & Clipboard Paste)."""
from pathlib import Path
import threading
import AppKit as A
from PyObjCTools import AppHelper
from .assistant import intent, status_text, plan, merge_unique_basenames, HELP


_worker_client = None
_worker_verify_lock = threading.Lock()
_worker_verify_active = False


def notice(title, message):
    alert = A.NSAlert.alloc().init()
    alert.setMessageText_(title)
    alert.setInformativeText_(message)
    alert.addButtonWithTitle_("OK")
    alert.runModal()


def _read_clipboard_text() -> str:
    pb = A.NSPasteboard.generalPasteboard()
    text = pb.stringForType_(A.NSPasteboardTypeString)
    return str(text) if text is not None else ""


def _browse_filenames():
    """Open native macOS file picker and return selected basenames only (never reads contents)."""
    panel = A.NSOpenPanel.openPanel()
    panel.setCanChooseFiles_(True)
    panel.setCanChooseDirectories_(False)
    panel.setAllowsMultipleSelection_(True)
    panel.setTitle_("Select up to 30 files (names only)")
    panel.setPrompt_("Add filenames")
    if panel.runModal() != A.NSModalResponseOK:
        return []
    names = []
    for url in panel.URLs():
        p = url.path()
        if p:
            names.append(Path(str(p)).name)
    return names


def ask(title, message, button, placeholder=""):
    alert = A.NSAlert.alloc().init()
    alert.setMessageText_(title)
    alert.setInformativeText_(message)
    field = A.NSTextField.alloc().initWithFrame_(A.NSMakeRect(0, 0, 410, 26))
    field.setPlaceholderString_(placeholder)
    alert.setAccessoryView_(field)
    alert.addButtonWithTitle_(button)
    alert.addButtonWithTitle_("Cancel")
    alert.window().setInitialFirstResponder_(field)
    return str(field.stringValue()) if alert.runModal() == A.NSAlertFirstButtonReturn else None


def scroll_text(value, editable, height):
    scroll = A.NSScrollView.alloc().initWithFrame_(A.NSMakeRect(0, 0, 460, height))
    scroll.setHasVerticalScroller_(True)
    scroll.setBorderType_(A.NSBezelBorder)
    view = A.NSTextView.alloc().initWithFrame_(A.NSMakeRect(0, 0, 440, height))
    view.setString_(value)
    view.setEditable_(editable)
    view.setSelectable_(True)
    view.setRichText_(False)
    view.setAutomaticQuoteSubstitutionEnabled_(False)
    view.setAutomaticDashSubstitutionEnabled_(False)
    view.setAutomaticSpellingCorrectionEnabled_(False)
    view.setContinuousSpellCheckingEnabled_(False)
    view.setGrammarCheckingEnabled_(False)
    if hasattr(view, "setAutomaticTextCompletionEnabled_"):
        view.setAutomaticTextCompletionEnabled_(False)
    scroll.setDocumentView_(view)
    return scroll, view


def organize():
    """Preview folder suggestions using Browse files, Cmd+V / Paste button, or typed filenames."""
    current_text = ""
    while True:
        alert = A.NSAlert.alloc().init()
        alert.setMessageText_("Organize files • Preview")
        alert.setInformativeText_(
            "Browse files, press ⌘V / click Paste, or type up to 30 filenames (one per line). "
            "Only filenames are read—nothing is opened, moved, or renamed on disk."
        )
        scroll, view = scroll_text(current_text, True, 180)
        alert.setAccessoryView_(scroll)
        alert.addButtonWithTitle_("Suggest folders")   # 1st button
        alert.addButtonWithTitle_("Browse files…")     # 2nd button
        alert.addButtonWithTitle_("Paste")             # 3rd button
        alert.addButtonWithTitle_("Cancel")            # 4th button
        alert.window().setInitialFirstResponder_(view)

        choice = alert.runModal()
        current_text = str(view.string())

        if choice == A.NSAlertSecondButtonReturn:
            picked = _browse_filenames()
            if picked:
                current_text = merge_unique_basenames(current_text, picked, limit=30)
            continue

        if choice == A.NSAlertThirdButtonReturn:
            pasted = _read_clipboard_text()
            if pasted.strip():
                current_text = merge_unique_basenames(
                    current_text, pasted.splitlines(), limit=30
                )
            else:
                notice("Clipboard empty", "Copy one or more filenames first, then click Paste or press ⌘V.")
            continue

        if choice != A.NSAlertFirstButtonReturn:
            return

        try:
            suggestions = plan(current_text)
        except ValueError as exc:
            notice("Check the list", str(exc))
            continue

        grouped = {}
        for s in suggestions:
            grouped.setdefault(s.folder, []).append(s)
        lines = []
        for folder, items in sorted(grouped.items()):
            lines.append(folder)
            for s in items:
                lines.append(f"  {s.name}\n    {s.reason}")
            lines.append("")
        result = A.NSAlert.alloc().init()
        result.setMessageText_("Kitty’s suggested folders")
        result.setInformativeText_(
            "Preview only. Folder names are suggestions, not existing locations. "
            "All original files remain untouched."
        )
        out, _ = scroll_text("\n".join(lines), False, 310)
        result.setAccessoryView_(out)
        result.addButtonWithTitle_("Close")
        result.runModal()
        return


def talk(controller, ai_controller=None):
    if ai_controller is not None and ai_controller.config.enabled:
        from .conversation_ui import show_conversation
        show_conversation(controller, ai_controller)
        return
    cmd = ask("Talk to Kitty", HELP, "Send", "How are you?")
    if cmd is None:
        return
    action = intent(cmd)
    if action == "status":
        brain = controller.brain
        notice("Kitty", status_text(brain.character, brain.energy, brain.mood, brain.bond, controller.mode))
    elif action in ("play", "pause", "chase"):
        # Existing controller is the sole authority for state changes.
        controller.chooseMode_(controller.mode_items[action])
        notice("Kitty", {
            "play": "Let’s explore!",
            "pause": "I’ll rest here.",
            "chase": "I’ll follow your cursor.",
        }[action])
    elif action == "calm":
        controller.calmDown_(None)
        notice("Kitty", "Taking a breath.")
    elif action in ("shadow", "snow"):
        if controller.switch_character(action):
            label = "Shadow Cat" if action == "shadow" else "Snow Cat"
            notice("Kitty", f"Switched to {label}.")
        else:
            notice("Kitty", f"Could not load {action} sprites. Check terminal output.")
    elif action == "toggle_cat":
        target = "snow" if controller.view.character == "shadow" else "shadow"
        if controller.switch_character(target):
            label = "Shadow Cat" if target == "shadow" else "Snow Cat"
            notice("Kitty", f"Switched to {label}.")
        else:
            notice("Kitty", f"Could not load {target} sprites. Check terminal output.")
    elif action == "organize":
        organize()
    else:
        notice("Kitty", HELP)


def vision_status(controller):
    info = controller.vision.diagnostics()
    perm = info["permission_granted"]
    if perm is False:
        body = (
            "Screen Recording permission: NOT GRANTED\n\n"
            "macOS is hiding app window contents from CursorKitty, so the cat can only land on "
            "window top edges and the desktop floor.\n\n"
            "To fix:\n"
            "1. Open System Settings > Privacy & Security > Screen Recording.\n"
            "2. Enable the app you launch Kitty from (Terminal or VS Code).\n"
            "3. Fully quit (⌘Q) and reopen Terminal or VS Code, then relaunch Kitty."
        )
    elif not info["enabled"]:
        body = "Visual line detection is currently paused (hidden or KITTY_VISION=0)."
    else:
        err = f"\nLast error: {info['last_error']}" if info["last_error"] else ""
        body = (
            "Screen Recording permission: GRANTED\n"
            f"Raw horizontal lines in last scan: {info['raw_lines']}\n"
            f"Active stabilized screen ledges: {info['active_ledges']}{err}\n\n"
            "Note: Detection works on the primary display. Open a window with clear horizontal "
            "dividers and switch to Play & explore."
        )
    notice("Screen line detection status", body)


def privacy():
    notice(
        "Local assistant",
        "Command matching and filename suggestions run locally. "
        "Browse files only reads the filenames you select—it never opens file contents, "
        "sends network requests, stores command history, moves/renames files, or runs shell commands.\n\n"
        "When local AI is enabled, Talk to Kitty uses the installed offline model with only the text "
        "you type and a small Kitty behaviour snapshot. It does not receive document contents, "
        "screenshots, or clipboard contents. Conversation history stays in RAM and can be cleared.\n\n"
        "Document understanding is disabled. It will remain unavailable until independent validation "
        "covers network isolation for document extraction, inference, and every broker process.\n\n"
        "The existing app is not independently network-sandboxed.",
    )


def verify_worker_isolation(on_security_lockout=None):
    """Run diagnostics in the background; they do not enable inference."""
    global _worker_client, _worker_verify_active
    from .ai_worker import EXPECTED_CHECKS, IsolationError, SandboxedWorkerClient

    with _worker_verify_lock:
        if _worker_verify_active:
            return
        _worker_verify_active = True
        if _worker_client is None:
            _worker_client = SandboxedWorkerClient()
        client = _worker_client

    def verify_in_background():
        global _worker_verify_active
        try:
            checks = client.verify_isolation()
            if set(checks) != EXPECTED_CHECKS or any(value != "DENIED" for value in checks.values()):
                result = (False, "The isolation results were incomplete or unexpected.")
            else:
                lines = [f"{name}: {checks[name]}" for name in sorted(EXPECTED_CHECKS)]
                result = (True, "The signed worker passed its startup sandbox probe. The worker will unload "
                          "after its configured idle period.\n\n" + "\n".join(lines)
                          + "\n\nThis validates the synthetic worker only. No LLM is loaded, and the main "
                          "CursorKitty application is not network-sandboxed.")
        except (IsolationError, OSError, RuntimeError) as exc:
            if client.locked_out and on_security_lockout is not None:
                on_security_lockout(str(exc))
            result = (False, f"The isolated worker did not pass verification and will not be used.\n\n{exc}\n\n"
                      "No model or user documents were processed. Restart CursorKitty after reviewing "
                      "the failure to clear the worker lockout.")
        finally:
            with _worker_verify_lock:
                _worker_verify_active = False
        title = "Offline worker isolation verified" if result[0] else "Offline worker verification failed"
        AppHelper.callAfter(notice, title, result[1])

    threading.Thread(target=verify_in_background, name="kitty-worker-diagnostic", daemon=True).start()


def close_worker():
    """Stop the optional worker when the desktop application exits."""
    global _worker_client
    from .ai_worker import stop_all_workers
    stop_all_workers()
    if _worker_client is not None:
        _worker_client = None
