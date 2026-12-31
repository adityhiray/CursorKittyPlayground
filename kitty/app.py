"""Native macOS overlay and menu bar (PyObjC). Start via run.command."""
import os
import time
from pathlib import Path
from dataclasses import replace
import objc
import AppKit as A
import Foundation as F
import Quartz as Q
from .physics import Pet, Platform, make_platforms
from .vision import VisionTracker
from .behavior import KittyBrain
from .interaction import PettingTracker
from .memory import MemoryStore

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "assets" / "sprites"
from .character_animation import CharacterAnimator
from .turn3d import TurnSequence
from .temperament import Temperament
from .motion import MotionState, angry_frame
from .assistant_ui import talk, organize, privacy, vision_status, verify_worker_isolation, close_worker
from .organizer_launcher import launch_or_activate_organizer
from .ai_controller import AIResourceController, AIState
from .ai_worker import stop_all_workers
from .ai_config import AIResourceConfig
from .ai_macos import NativeMacResourceSampler

try:
    AI_SAMPLER = NativeMacResourceSampler()
    AI_CONTROLLER = AIResourceController(
        measure_resources=AI_SAMPLER,
        low_power_mode=AI_SAMPLER.low_power_mode,
        memory_pressure=AI_SAMPLER.memory_pressure,
        hardware_validator=AI_SAMPLER.validate_config,
        other_model_active=AI_SAMPLER.other_model_active,
    )
except Exception:
    AI_SAMPLER = None
    def _unavailable_ai_measurement(*_args):
        raise RuntimeError("Native macOS resource measurement is unavailable")
    AI_CONTROLLER = AIResourceController(
        measure_resources=_unavailable_ai_measurement,
        low_power_mode=lambda: True,
        memory_pressure=lambda: True,
    )

CHARACTER_ROOT = ROOT / "assets" / "characters"
CHARACTERS = {
    "shadow": "Shadow Cat (3D)",
    "snow": "Snow Cat (3D)",
}
CHARACTER_KEY = "CursorKittyPlayground.selectedCharacter"


def screen_geometry():
    # Core Graphics uses top-left; AppKit uses bottom-left. Use the primary display.
    primary = A.NSScreen.screens()[0]
    frame = primary.frame()
    visible = primary.visibleFrame()
    height = frame.origin.y + frame.size.height
    return (
        float(visible.origin.x),
        float(height - visible.origin.y - visible.size.height),
        float(visible.origin.x + visible.size.width),
        float(height - visible.origin.y),
    ), float(height)


def cursor():
    p = Q.CGEventGetLocation(Q.CGEventCreate(None))
    return float(p.x), float(p.y)


def windows():
    options = Q.kCGWindowListOptionOnScreenOnly | Q.kCGWindowListExcludeDesktopElements
    raw = Q.CGWindowListCopyWindowInfo(options, Q.kCGNullWindowID) or []
    rects = []
    for w in raw:
        if w.get(Q.kCGWindowLayer, 0) != 0 or w.get(Q.kCGWindowOwnerPID) == os.getpid():
            continue
        if w.get(Q.kCGWindowAlpha, 1.0) < .1:
            continue
        b = w.get(Q.kCGWindowBounds, {})
        x, y, width, height = (float(b.get(k, 0)) for k in ("X", "Y", "Width", "Height"))
        if width < 12 or height < 12:
            continue
        rects.append((str(w.get(Q.kCGWindowNumber, 0)), x, y, width, height))
    return rects


class KittyView(A.NSView):
    def initWithFrame_(self, frame):
        self = objc.super(KittyView, self).initWithFrame_(frame)
        if self is None:
            return None
        self.images = {}
        self.form_mix = 0.
        self.sprite = "idle"
        self.right = True
        self.turn = TurnSequence()
        self.character = "snow"
        self.animator = CharacterAnimator()
        self.motion = MotionState()
        self.heart_visible = False
        self.select_character("snow")
        return self

    def isOpaque(self):
        return False

    @objc.python_method
    def select_character(self, name):
        if name not in CHARACTERS:
            return False
        char_dir = CHARACTER_ROOT / name
        paths = {
            p.stem: p
            for p in char_dir.glob("*.png")
            if not p.name.startswith("._")
        }
        images = {}
        for stem, p in paths.items():
            image = A.NSImage.alloc().initWithContentsOfFile_(str(p))
            if image is not None:
                images[stem] = image
        required = {"idle", "sit", "sleep", "jump"} | {f"walk_{i:02d}" for i in range(8)}
        required |= {"left_" + n for n in required}
        required |= {f"turn_{mode}_{i:02d}" for mode in ("stand", "sit", "jump") for i in range(1, 12)}
        if not required.issubset(images):
            missing = sorted(required - set(images))[:6]
            print(f"Character assets missing for {name}: {missing}", flush=True)
            return False
        self.images = images
        self.character = name
        self.form_mix = 0.
        self.animator = CharacterAnimator()
        self.turn = TurnSequence(self.right)
        self.motion = MotionState()
        self.sprite = "idle" if self.right else "left_idle"
        self.setNeedsDisplay_(True)
        self.displayIfNeeded()
        return True

    @objc.python_method
    def update_sprite(self, name, right):
        now = time.monotonic()
        name = self.animator.choose(name, self.images, now)
        if name not in self.images:
            name = "idle"
        frame, displayed_right = self.turn.update(right, now, name)
        frame = self.motion.select(name, frame, displayed_right, now, self.images)
        if frame not in self.images:
            frame = "idle" if displayed_right else "left_idle"
        if self.sprite != frame or self.right != displayed_right:
            self.sprite = frame
            self.right = displayed_right
            self.setNeedsDisplay_(True)

    @objc.python_method
    def show_heart(self, visible):
        if self.heart_visible != visible:
            self.heart_visible = visible
            self.setNeedsDisplay_(True)

    @objc.python_method
    def set_form_mix(self, mix):
        if self.form_mix != mix:
            self.form_mix = mix
            self.setNeedsDisplay_(True)

    def drawRect_(self, rect):
        context = A.NSGraphicsContext.currentContext()
        if context is None:
            return
        A.NSGraphicsContext.saveGraphicsState()
        try:
            # Explicitly clear transparent pixels before each new sprite.
            A.NSColor.clearColor().set()
            A.NSRectFillUsingOperation(self.bounds(), A.NSCompositingOperationCopy)
            context.setImageInterpolation_(A.NSImageInterpolationHigh)
            b = self.bounds()
            image = self.images.get(self.sprite)
            angry = self.images.get("angry_" + angry_frame(self.sprite))
            mix = self.form_mix if angry is not None else 0.
            if image and mix < 1.:
                image.drawInRect_fromRect_operation_fraction_(
                    b, A.NSMakeRect(0, 0, 0, 0), A.NSCompositingOperationSourceOver, 1. - mix
                )
            if angry and mix > 0.:
                angry.drawInRect_fromRect_operation_fraction_(
                    b, A.NSMakeRect(0, 0, 0, 0), A.NSCompositingOperationSourceOver, mix
                )
        finally:
            A.NSGraphicsContext.restoreGraphicsState()
        if self.heart_visible:
            # Small heart drawn in the top corner, independent of sprite mirroring.
            w = self.bounds().size.width
            h = self.bounds().size.height
            x = w * .18 if self.right else w * .82
            y = h * .86
            r = w * .078
            heart = A.NSBezierPath.bezierPath()
            heart.moveToPoint_(A.NSMakePoint(x, y - r))
            heart.curveToPoint_controlPoint1_controlPoint2_(
                A.NSMakePoint(x - r, y + r * .25),
                A.NSMakePoint(x - r * .5, y - r * .5),
                A.NSMakePoint(x - r, y - r * .1),
            )
            heart.curveToPoint_controlPoint1_controlPoint2_(
                A.NSMakePoint(x, y + r * .45),
                A.NSMakePoint(x - r, y + r),
                A.NSMakePoint(x - r * .25, y + r),
            )
            heart.curveToPoint_controlPoint1_controlPoint2_(
                A.NSMakePoint(x + r, y + r * .25),
                A.NSMakePoint(x + r * .25, y + r),
                A.NSMakePoint(x + r, y + r),
            )
            heart.curveToPoint_controlPoint1_controlPoint2_(
                A.NSMakePoint(x, y - r),
                A.NSMakePoint(x + r, y - r * .1),
                A.NSMakePoint(x + r * .5, y - r * .5),
            )
            heart.closePath()
            A.NSColor.colorWithCalibratedRed_green_blue_alpha_(1., .32, .48, 1.).setFill()
            heart.fill()


class Controller(F.NSObject):
    @objc.python_method
    def _install_edit_menu(self):
        """Register standard Edit shortcuts (Cmd+V/C/X/A/Z) so NSAlert text boxes support paste."""
        main_menu = A.NSMenu.alloc().initWithTitle_("MainMenu")

        app_item = A.NSMenuItem.alloc().initWithTitle_action_keyEquivalent_("", None, "")
        app_menu = A.NSMenu.alloc().initWithTitle_("CursorKitty")
        app_item.setSubmenu_(app_menu)
        main_menu.addItem_(app_item)

        edit_item = A.NSMenuItem.alloc().initWithTitle_action_keyEquivalent_("Edit", None, "")
        edit_menu = A.NSMenu.alloc().initWithTitle_("Edit")
        for title, action, key, mods in (
            ("Undo", "undo:", "z", A.NSEventModifierFlagCommand),
            ("Redo", "redo:", "Z", A.NSEventModifierFlagCommand | A.NSEventModifierFlagShift),
            ("Cut", "cut:", "x", A.NSEventModifierFlagCommand),
            ("Copy", "copy:", "c", A.NSEventModifierFlagCommand),
            ("Paste", "paste:", "v", A.NSEventModifierFlagCommand),
            ("Select All", "selectAll:", "a", A.NSEventModifierFlagCommand),
        ):
            mi = A.NSMenuItem.alloc().initWithTitle_action_keyEquivalent_(title, action, key)
            mi.setKeyEquivalentModifierMask_(mods)
            edit_menu.addItem_(mi)
        edit_item.setSubmenu_(edit_menu)
        main_menu.addItem_(edit_item)

        self.main_menu = main_menu
        self.edit_menu = edit_menu
        self.app.setMainMenu_(main_menu)

    def applicationDidFinishLaunching_(self, notification):
        self.app = A.NSApplication.sharedApplication()
        self.app.setActivationPolicy_(A.NSApplicationActivationPolicyAccessory)
        self._install_edit_menu()

        self.vision = VisionTracker()
        self.vision.start()
        self.mode = "play"
        self.brain = KittyBrain()
        self.petting = PettingTracker()
        self.temperament = Temperament()
        self.memory = MemoryStore()
        saved = self.memory.load()
        if saved is not None:
            for name, record in saved["cats"].items():
                self.brain.bonds[name] = record["bond"]
                self.brain.happiness[name] = record["happiness"]
        self.last_memory_save = time.monotonic()
        print(
            "Kitten memory: " + ("local memory ready" if self.memory.enabled else "unavailable; session only"),
            flush=True,
        )
        self.heart_until = 0.
        self.last_brain_action = None
        self.visible = True
        self.size_options = (60, 80, 100, 120, 150, 200, 250, 300, 400)
        self.size_key = "CursorKittyPlayground.sizePercent"
        saved_size = F.NSUserDefaults.standardUserDefaults().integerForKey_(self.size_key)
        self.size_percent = saved_size if saved_size in self.size_options else 120
        self.size = 88. * self.size_percent / 100.
        self.foot_margin = 15. * self.size_percent / 100.
        self.speed = 190.
        self.bounds, self.screen_height = screen_geometry()
        self.rectangles = windows()
        self.platforms = make_platforms(self.rectangles, self.bounds, headroom=self.size * .82)
        x, y = cursor()
        left, top, right, bottom = self.bounds
        x = min(max(x, left + self.size / 2), right - self.size / 2)
        y = min(max(y, top + self.size * .8), bottom)
        # Start perched on a real window if one is available.
        candidates = [p for p in self.platforms if p.id != "floor"] or self.platforms
        perch = min(candidates, key=lambda p: abs(p.clamp(x, self.foot_margin) - x) + abs(p.y - y))
        self.pet = Pet(
            perch.clamp(x, self.foot_margin), perch.y,
            grounded=True, support=perch.id, foot_margin=self.foot_margin,
        )
        self.last = time.monotonic()
        self.last_scan = 0.
        self.frame_phase = 0.
        self.panel = A.NSPanel.alloc().initWithContentRect_styleMask_backing_defer_(
            A.NSMakeRect(0, 0, self.size, self.size),
            A.NSWindowStyleMaskBorderless | A.NSWindowStyleMaskNonactivatingPanel,
            A.NSBackingStoreBuffered, False,
        )
        self.panel.setOpaque_(False)
        self.panel.setBackgroundColor_(A.NSColor.clearColor())
        self.panel.setHasShadow_(False)
        self.panel.setIgnoresMouseEvents_(True)
        self.panel.setHidesOnDeactivate_(False)
        self.panel.setLevel_(A.NSStatusWindowLevel)
        self.panel.setCollectionBehavior_(
            A.NSWindowCollectionBehaviorCanJoinAllSpaces
            | A.NSWindowCollectionBehaviorFullScreenAuxiliary
            | A.NSWindowCollectionBehaviorStationary
        )
        self.panel.setReleasedWhenClosed_(False)
        self.view = KittyView.alloc().initWithFrame_(A.NSMakeRect(0, 0, self.size, self.size))
        self.view.setAutoresizingMask_(A.NSViewWidthSizable | A.NSViewHeightSizable)
        self.panel.setContentView_(self.view)

        defaults = F.NSUserDefaults.standardUserDefaults()
        selected = os.environ.get("CURSORKITTY_CHARACTER") or defaults.stringForKey_(CHARACTER_KEY)
        if selected and selected in CHARACTERS:
            self.view.select_character(str(selected))
        self.brain.set_character(self.view.character)

        self.status = A.NSStatusBar.systemStatusBar().statusItemWithLength_(A.NSVariableStatusItemLength)
        self.status.button().setTitle_("🐾")
        self.status.button().setToolTip_("CursorKitty Playground")
        self.menu = A.NSMenu.alloc().initWithTitle_("CursorKitty Playground")
        self.menu.setAutoenablesItems_(False)
        self._build_ai_menu()
        self._refresh_ai_menu()

        self.mode_items = {}
        for key, title in [("play", "Play & explore"), ("chase", "Chase cursor"), ("pause", "Rest here")]:
            item = self._item(title, "chooseMode:", represented=key)
            item.setEnabled_(True)
            self.mode_items[key] = item
            self.menu.addItem_(item)

        self.menu.addItem_(A.NSMenuItem.separatorItem())

        self.character_parent = A.NSMenuItem.alloc().initWithTitle_action_keyEquivalent_("Choose cat", None, "")
        self.character_menu = A.NSMenu.alloc().initWithTitle_("Choose cat")
        self.character_menu.setAutoenablesItems_(False)
        self.character_items = {}
        for key, title in CHARACTERS.items():
            item = self._item(title, "chooseCharacter:", represented=key)
            item.setEnabled_(True)
            self.character_items[key] = item
            self.character_menu.addItem_(item)
        self.menu.setSubmenu_forItem_(self.character_menu, self.character_parent)
        self.character_parent.setEnabled_(True)
        self.menu.addItem_(self.character_parent)

        self.switch_cat_item = self._item("Switch cat (Shadow ↔ Snow)", "toggleCharacter:")
        self.switch_cat_item.setEnabled_(True)
        self.menu.addItem_(self.switch_cat_item)

        self.menu.addItem_(A.NSMenuItem.separatorItem())

        self.size_parent = A.NSMenuItem.alloc().initWithTitle_action_keyEquivalent_("Kitten size", None, "")
        self.size_menu = A.NSMenu.alloc().initWithTitle_("Kitten size")
        self.size_menu.setAutoenablesItems_(False)
        self.size_items = {}
        for percent in self.size_options:
            label = f"{percent}%" + (" (normal)" if percent == 120 else " (inspect)" if percent == 300 else "")
            item = self._item(label, "chooseKittenSize:", represented=str(percent))
            item.setEnabled_(True)
            self.size_items[percent] = item
            self.size_menu.addItem_(item)
        self.menu.setSubmenu_forItem_(self.size_menu, self.size_parent)
        self.size_parent.setEnabled_(True)
        self.menu.addItem_(self.size_parent)

        self.menu.addItem_(A.NSMenuItem.separatorItem())
        self.auto_anger_item = self._item("Automatic angry form", "toggleAutoAnger:")
        self.auto_anger_item.setEnabled_(True)
        self.menu.addItem_(self.auto_anger_item)
        self.menu.addItem_(self._item("Show angry form (8 s)", "showAngryForm:"))
        self.menu.addItem_(self._item("Calm down", "calmDown:"))
        self.menu.addItem_(A.NSMenuItem.separatorItem())
        self.hide_item = self._item("Hide kitten", "toggleVisible:")
        self.menu.addItem_(self.hide_item)
        self.menu.addItem_(self._item("Reset onto nearest platform", "resetPet:"))
        self.menu.addItem_(self._item("Screen line detection status…", "visionStatus:"))
        self.menu.addItem_(A.NSMenuItem.separatorItem())
        for title, selector in (
            ("Talk to Kitty…", "talkToKitty:"),
            ("Organize Files…", "openFileOrganizer:"),
            ("Organize files (preview)…", "previewOrganization:"),
            ("Verify offline worker isolation…", "verifyWorkerIsolation:"),
            ("Assistant privacy…", "assistantPrivacy:"),
        ):
            item = self._item(title, selector)
            item.setEnabled_(True)
            self.menu.addItem_(item)
        self.menu.addItem_(A.NSMenuItem.separatorItem())
        self.menu.addItem_(self._item("Quit CursorKitty", "quit:", key="q"))
        self.status.setMenu_(self.menu)
        self._menu_state()
        self._place()
        self.panel.orderFrontRegardless()
        self.timer = F.NSTimer.timerWithTimeInterval_target_selector_userInfo_repeats_(
            1. / 60., self, "tick:", None, True
        )
        F.NSRunLoop.mainRunLoop().addTimer_forMode_(self.timer, F.NSRunLoopCommonModes)

    @objc.python_method
    def _build_ai_menu(self):
        self.ai_parent = A.NSMenuItem.alloc().initWithTitle_action_keyEquivalent_("Local AI", None, "")
        self.ai_menu = A.NSMenu.alloc().initWithTitle_("Local AI")
        self.ai_menu.setAutoenablesItems_(False)
        entries = (
            ("Enable local AI", "toggleLocalAI:"),
            ("Test Local AI (synthetic prompt)", "testLocalAI:"),
            ("AI state: Disabled", None),
            ("Operating mode: Balanced", "chooseAIMode:"),
            ("AI Settings…", "showAISettings:"),
            ("Resource Usage…", "showAIResources:"),
            ("Unload AI model", "unloadAI:"),
            ("Stop AI Immediately", "stopAIImmediately:"),
            ("Privacy and isolation status…", "showAIPrivacy:"),
        )
        self.ai_items = {}
        for title, action in entries:
            if action is None:
                item = A.NSMenuItem.alloc().initWithTitle_action_keyEquivalent_(title, None, "")
            else:
                item = self._item(title, action)
            item.setEnabled_(True)
            self.ai_items[action or title] = item
            self.ai_menu.addItem_(item)
        self.menu.setSubmenu_forItem_(self.ai_menu, self.ai_parent)
        self.ai_parent.setEnabled_(True)
        self.menu.addItem_(self.ai_parent)

    def toggleLocalAI_(self, sender):
        try:
            AI_CONTROLLER.set_enabled(not AI_CONTROLLER.config.enabled)
        except Exception as exc:
            A.NSAlert.alertWithMessageText_defaultButton_alternateButton_otherButton_informativeTextWithFormat_(
                "AI setting could not be saved", "OK", None, None, "%s", str(exc)
            ).runModal()
        self._refresh_ai_menu()

    def chooseAIMode_(self, sender):
        modes = ("Adaptive", "Eco", "Balanced", "Performance", "Custom")
        alert = A.NSAlert.alloc().init()
        alert.setMessageText_("Choose AI operating mode")
        alert.setInformativeText_(
            "All operating modes use Qwen3 1.7B CPU-only. Adaptive is the default (2-thread cap); "
            "manual RAM, CPU, and context limits are always treated as hard maximums."
        )
        popup = A.NSPopUpButton.alloc().initWithFrame_pullsDown_(A.NSMakeRect(0, 0, 260, 28), False)
        popup.addItemsWithTitles_(list(modes))
        current = AI_CONTROLLER.config.preset if AI_CONTROLLER.config.preset in modes else "Adaptive"
        popup.selectItemWithTitle_(current)
        alert.setAccessoryView_(popup)
        alert.addButtonWithTitle_("Apply")
        alert.addButtonWithTitle_("Cancel")
        if alert.runModal() == A.NSAlertFirstButtonReturn:
            mode = str(popup.titleOfSelectedItem())
            cfg = (replace(AI_CONTROLLER.config, preset="Custom") if mode == "Custom" else
                   AIResourceConfig.from_preset(mode, enabled=AI_CONTROLLER.config.enabled))
            from .ai_settings_ui import apply_settings_async
            apply_settings_async(AI_CONTROLLER, cfg, self)
        self._refresh_ai_menu()

    def showAISettings_(self, sender):
        from .ai_settings_ui import show_settings
        show_settings(AI_CONTROLLER, AI_SAMPLER, self)
        self._refresh_ai_menu()

    def showAIResources_(self, sender):
        from .ai_settings_ui import show_resources
        show_resources(AI_CONTROLLER, AI_SAMPLER)

    def testLocalAI_(self, sender):
        if not AI_CONTROLLER.config.enabled:
            self._show_local_ai_test_result({
                "ok": False, "text": "Enable local AI in the menu before running the synthetic test."
            })
            return
        if not AI_CONTROLLER.model_installed:
            self._show_local_ai_test_result({"ok": False, "text": "Qwen3 1.7B model is not installed."})
            return
        future = AI_CONTROLLER.infer_synthetic_adaptive_async(
            "Reply exactly with the phrase: CursorKitty local AI is ready.",
            mode=AI_CONTROLLER.effective_mode,
        )

        def completed(done):
            try:
                outcome = done.result()
                result = outcome["result"] if isinstance(outcome, dict) and "result" in outcome else outcome
                profile = outcome.get("profile") if isinstance(outcome, dict) else None
                payload = {"ok": True, "text": result["text"], "metrics": result, "profile": profile}
            except Exception as exc:
                payload = {"ok": False, "text": str(exc)}
            self.performSelectorOnMainThread_withObject_waitUntilDone_(
                "showLocalAITestResult:", payload, False
            )

        future.add_done_callback(completed)

    def showLocalAITestResult_(self, payload):
        self._show_local_ai_test_result(payload)

    @objc.python_method
    def _show_local_ai_test_result(self, payload):
        alert = A.NSAlert.alloc().init()
        alert.setMessageText_("Local AI test completed" if payload.get("ok") else "Local AI test unavailable")
        details = payload.get("text", "No result")
        metrics = payload.get("metrics")
        profile = payload.get("profile")
        if profile:
            details += f"\n\nProfile: {profile}"
        if metrics:
            details += (f"\nModel load: {metrics['load_time_ms']:.0f} ms; "
                        f"inference: {metrics['inference_time_ms']:.0f} ms; "
                        f"{metrics['tokens_per_second']:.2f} tokens/s")
        alert.setInformativeText_(details)
        alert.addButtonWithTitle_("OK")
        alert.runModal()
        self._refresh_ai_menu()

    def unloadAI_(self, sender):
        AI_CONTROLLER.unload_worker()
        self._refresh_ai_menu()

    def stopAIImmediately_(self, sender):
        AI_CONTROLLER.stop()
        stop_all_workers()
        self._refresh_ai_menu()

    def showAIPrivacy_(self, sender):
        alert = A.NSAlert.alloc().init()
        alert.setMessageText_("Local AI Privacy and Isolation")
        lockout = "Security lockout is active; explicit review is required." if AI_CONTROLLER.worker.locked_out else "No security lockout is active."
        alert.setInformativeText_(
            f"AI state: {AI_CONTROLLER.state.value}. {lockout}\n\n"
            f"Model installed: {AI_CONTROLLER.model_installed}; model loaded: {AI_CONTROLLER.model_loaded}. "
            "The menu test uses a fixed synthetic prompt only. Personal document processing remains disabled. "
            "Use ‘Verify offline worker isolation…’ for the explicit ten-check sandbox diagnostic. "
            "Synthetic diagnostics are not proof of actual LLM isolation."
        )
        alert.addButtonWithTitle_("OK")
        alert.runModal()

    @objc.python_method
    def _refresh_ai_menu(self):
        self.ai_items["toggleLocalAI:"].setTitle_("Disable local AI" if AI_CONTROLLER.config.enabled else "Enable local AI")
        self.ai_items["AI state: Disabled"].setTitle_(f"AI state: {AI_CONTROLLER.state.value}")
        self.ai_items["chooseAIMode:"].setTitle_(f"Operating mode: {AI_CONTROLLER.config.preset}")
        self.ai_items["testLocalAI:"].setEnabled_(
            AI_CONTROLLER.config.enabled and AI_CONTROLLER.model_installed
            and not AI_CONTROLLER.worker.locked_out
        )

    @objc.python_method
    def _item(self, title, action, key="", represented=None):
        item = A.NSMenuItem.alloc().initWithTitle_action_keyEquivalent_(title, action, key)
        item.setTarget_(self)
        item.setEnabled_(True)
        if represented is not None:
            item.setRepresentedObject_(represented)
        return item

    @objc.python_method
    def _menu_state(self):
        for mode, item in self.mode_items.items():
            item.setState_(A.NSControlStateValueOn if self.mode == mode else A.NSControlStateValueOff)
        for percent, item in self.size_items.items():
            item.setState_(A.NSControlStateValueOn if self.size_percent == percent else A.NSControlStateValueOff)
        self.auto_anger_item.setState_(
            A.NSControlStateValueOn if self.temperament.automatic else A.NSControlStateValueOff
        )
        self.hide_item.setTitle_("Hide kitten" if self.visible else "Show kitten")
        for key, item in self.character_items.items():
            item.setState_(A.NSControlStateValueOn if self.view.character == key else A.NSControlStateValueOff)
        next_label = "Snow Cat" if self.view.character == "shadow" else "Shadow Cat"
        self.switch_cat_item.setTitle_(f"Switch cat → {next_label}")

    @objc.python_method
    def switch_character(self, name):
        name = str(name)
        if not self.view.select_character(name):
            return False
        self.brain.set_character(name)
        self.temperament.soothe()
        self.temperament.mix = 0.
        self.view.set_form_mix(0.)
        self.petting.reset()
        self.heart_until = 0.
        self.view.show_heart(False)
        self.last_brain_action = None
        self.pet.goal_timer = 0.
        self.pet.resting = 0.
        F.NSUserDefaults.standardUserDefaults().setObject_forKey_(name, CHARACTER_KEY)
        self._menu_state()
        self.view.setNeedsDisplay_(True)
        self.panel.displayIfNeeded()
        if self.visible:
            self.panel.orderFrontRegardless()
        print(f"Kitten: switched to {name}", flush=True)
        return True

    def chooseCharacter_(self, sender):
        rep = sender.representedObject() if sender is not None else None
        name = str(rep) if rep else None
        if name not in CHARACTERS:
            for key, item in self.character_items.items():
                if item == sender:
                    name = key
                    break
        if name:
            self.switch_character(name)

    def toggleCharacter_(self, sender):
        target = "snow" if self.view.character == "shadow" else "shadow"
        self.switch_character(target)

    def chooseMode_(self, sender):
        self.mode = str(sender.representedObject())
        self.brain.reset_context()
        self.petting.reset()
        self.heart_until = 0.
        self.view.show_heart(False)
        self.last_brain_action = None
        self.pet.goal_timer = 0
        self.pet.resting = 0
        self._menu_state()

    def chooseKittenSize_(self, sender):
        percent = int(sender.representedObject())
        if percent not in self.size_options or percent == self.size_percent:
            return
        self.size_percent = percent
        self.size = 88. * percent / 100.
        self.foot_margin = 15. * percent / 100.
        self.pet.foot_margin = self.foot_margin
        # Keep the existing pet and feet anchor, rather than resetting its behaviour.
        support = next((p for p in self.platforms if p.id == self.pet.support), None)
        if self.pet.grounded and support is not None:
            margin = max(self.foot_margin, self.size * .5) if support.id == "floor" else self.foot_margin
            self.pet.x = support.clamp(self.pet.x, margin)
        self.pet.goal_timer = 0.
        self.panel.setContentSize_(A.NSMakeSize(self.size, self.size))
        self.view.setFrameSize_(A.NSMakeSize(self.size, self.size))
        self.view.setNeedsDisplay_(True)
        self.last_scan = 0.
        if hasattr(self, "petting"):
            self.petting.reset()
        self._place()
        F.NSUserDefaults.standardUserDefaults().setInteger_forKey_(percent, self.size_key)
        self._menu_state()

    def showAngryForm_(self, sender):
        if not self.visible:
            return
        if self.pet.state == "sleep" or self.brain.action in ("rest", "petting"):
            self.pet.resting = 0.
            if self.pet.grounded:
                self.pet.state = "idle"
            self.brain.reset_context()
            self.last_brain_action = None
        self.temperament.trigger()

    def calmDown_(self, sender):
        self.temperament.soothe()

    def toggleAutoAnger_(self, sender):
        self.temperament.automatic = not self.temperament.automatic
        if not self.temperament.automatic:
            self.temperament.soothe()
        self._menu_state()

    def toggleVisible_(self, sender):
        self.visible = not self.visible
        self.temperament.soothe()
        self.temperament.mix = 0.
        self.view.set_form_mix(0.)
        self.petting.reset()
        self.heart_until = 0.
        self.view.show_heart(False)
        if self.visible:
            self.vision.enabled.set()
            self.brain.previous_mouse = None
            self.last = time.monotonic()
            self.panel.orderFrontRegardless()
        else:
            self.vision.enabled.clear()
            self.panel.orderOut_(None)
        self._menu_state()

    def resetPet_(self, sender):
        self.bounds, self.screen_height = screen_geometry()
        self.platforms = make_platforms(windows(), self.bounds, headroom=self.size * .82)
        x, y = cursor()
        best = min(self.platforms, key=lambda p: abs(p.clamp(x, self.foot_margin) - x) + abs(p.y - y))
        self.pet = Pet(
            best.clamp(x, self.foot_margin), best.y,
            grounded=True, support=best.id, foot_margin=self.foot_margin,
        )
        self._place()

    @objc.python_method
    def save_memory(self):
        if self.memory.enabled:
            if not self.memory.save(self.brain.bonds, self.brain.happiness):
                print("Kitten memory: write refused; session only", flush=True)
        self.last_memory_save = time.monotonic()

    def talkToKitty_(self, sender):
        self.app.activateIgnoringOtherApps_(True)
        talk(self, AI_CONTROLLER)

    def openFileOrganizer_(self, sender):
        result = launch_or_activate_organizer()
        if not result.get("ok"):
            alert = A.NSAlert.alloc().init()
            alert.setMessageText_("Could not open File Organizer")
            alert.setInformativeText_(result.get("message", "CursorKittyFileOrganizer.app is unavailable."))
            alert.addButtonWithTitle_("OK")
            alert.runModal()

    def previewOrganization_(self, sender):
        self.app.activateIgnoringOtherApps_(True)
        organize()

    def assistantPrivacy_(self, sender):
        self.app.activateIgnoringOtherApps_(True)
        privacy()

    def verifyWorkerIsolation_(self, sender):
        self.app.activateIgnoringOtherApps_(True)
        verify_worker_isolation(AI_CONTROLLER.record_security_lockout)

    def visionStatus_(self, sender):
        self.app.activateIgnoringOtherApps_(True)
        vision_status(self)

    def quit_(self, sender):
        self.save_memory()
        AI_CONTROLLER.stop()
        stop_all_workers()
        close_worker()
        self.memory.close()
        self.vision.stop()
        self.timer.invalidate()
        self.app.terminate_(None)

    @objc.python_method
    def _place(self):
        # The rendered paws sit about 15% above the bottom of the sprite.
        left = self.pet.x - self.size * .5
        bottom = self.screen_height - self.pet.y - self.size * .15
        pos = A.NSMakePoint(left, bottom)
        old = self.panel.frame().origin
        if abs(old.x - pos.x) > .1 or abs(old.y - pos.y) > .1:
            self.panel.setFrameOrigin_(pos)

    def tick_(self, timer):
        now = time.monotonic()
        if now - getattr(self, "last_ai_menu_refresh", 0) > 1:
            self.last_ai_menu_refresh = now
            self._refresh_ai_menu()
        dt = min(now - self.last, .04)
        self.last = now
        if not self.visible:
            return
        if now - self.last_scan > .25:
            self.last_scan = now
            self.bounds, self.screen_height = screen_geometry()
            rects = windows()
            self.platforms = make_platforms(
                rects, self.bounds, headroom=self.size * .82
            )

            xmin, ymin, xmax, ymax = self.bounds
            for p in self.vision.snapshot():
                left = max(p["left"], xmin)
                right = min(p["right"], xmax)
                y = p["y"]
                if right - left >= 70 and ymin + self.size * .82 <= y <= ymax - 20:
                    self.platforms.append(Platform(p["id"], left, right, y))

        if (
            self.pet.x < self.bounds[0] - 3
            or self.pet.x > self.bounds[2] + 3
            or self.pet.y > self.bounds[3] + 5
        ):
            self.resetPet_(None)
        mouse = cursor()

        if self.petting.update(
            dt, mouse, self.pet, self.size, self.view.character,
            enabled=self.mode == "play" and self.brain.action not in ("rest", "petting"),
        ):
            if self.brain.pet():
                self.save_memory()
                self.heart_until = now + 3.
                print(
                    f"Kitten: petted | Happiness: {self.brain.mood:.0f} | Bond: {self.brain.bond:.0f}",
                    flush=True,
                )
        self.view.show_heart(now < self.heart_until)
        if now - self.last_memory_save >= 60.:
            self.save_memory()

        if self.mode == "play":
            action = self.brain.update(dt, mouse, self.pet)
            if action != self.last_brain_action:
                print(
                    f"Kitten: {action} | Energy: {self.brain.energy:.0f}",
                    flush=True,
                )
                self.pet.goal_timer = 0
                self.pet.resting = 0
                self.last_brain_action = action

            effective_mode = {
                "wander": "stroll", "explore": "explore",
                "observe": "pause", "stalk": "stalk",
                "pounce": "pounce", "zoomies": "stroll",
                "groom": "pause", "rest": "pause", "stretch": "pause", "petting": "pause",
            }[action]
            movement_speed = self.speed * {
                "wander": .56, "explore": .66, "stalk": .30,
                "pounce": .85, "zoomies": 1.30,
            }.get(action, 1.)
        else:
            action = None
            effective_mode = self.mode
            movement_speed = self.speed

        self.pet.step(
            dt,
            self.platforms,
            self.bounds,
            mouse,
            mode=effective_mode,
            speed=movement_speed,
        )

        if self.pet.grounded:
            if action in ("observe", "groom", "stretch", "petting"):
                self.pet.state = "sit"
                self.pet.resting = 0
            elif action == "rest" and self.brain.elapsed > 2.5:
                self.pet.state = "sleep"
            elif action in ("wander", "explore", "stalk", "pounce", "zoomies") and self.pet.state == "sleep":
                self.pet.state = "sit"
            if action in ("observe", "stalk") and abs(mouse[0] - self.pet.x) > 10:
                self.pet.facing_right = mouse[0] > self.pet.x
        state = self.pet.state
        if state in ("walk", "run"):
            cadence = 15 if state == "run" else 9
            self.frame_phase = (self.frame_phase + dt * cadence) % 8
            sprite = f"{'run' if state == 'run' else 'walk'}_{int(self.frame_phase):02d}"
        elif state in ("jump", "fall"):
            sprite = "jump"
        elif state in ("sit", "sleep"):
            sprite = state
        else:
            sprite = "idle"
        if self.pet.grounded and action == "groom":
            sprite = f"groom_{int(self.brain.elapsed * 5) % 6:02d}"
        elif self.pet.grounded and action == "stretch":
            sprite = f"stretch_{min(4, int(self.brain.elapsed * 5 / 1.7)):02d}"
        elif self.pet.grounded and action == "petting":
            sprite = "sit_blink" if "sit_blink" in self.view.images else "sit"
        if action == "petting":
            self.temperament.soothe()
        self.view.set_form_mix(
            self.temperament.update(
                dt, mouse, self.pet, self.size,
                enabled=self.mode == "play" and action not in ("petting", "rest"),
            )
        )
        self.view.update_sprite(sprite, self.pet.facing_right)
        self._place()


def main():
    if any(not (CHARACTER_ROOT / c / "idle.png").exists() for c in CHARACTERS):
        raise FileNotFoundError("3D kitten assets missing")
    app = A.NSApplication.sharedApplication()
    delegate = Controller.alloc().init()
    app.setDelegate_(delegate)
    app.run()


if __name__ == "__main__":
    main()
