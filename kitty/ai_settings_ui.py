"""Small native AppKit AI settings and resource windows."""
import AppKit as A
import Foundation as F
import threading
from PyObjCTools import AppHelper

from .ai_config import AIResourceConfig
from .ai_controller import estimate_model_allocation_gb


class _SliderValueTarget(A.NSObject):
    def sliderChanged_(self, sender):
        value = sender.floatValue() if sender.tag() == 1 else sender.integerValue()
        self.value_label.setStringValue_(f"{value:.1f} GB" if sender.tag() == 1 else str(value))


def _control_row(label, control, y, width=480):
    text = A.NSTextField.alloc().initWithFrame_(A.NSMakeRect(18, y, 205, 24))
    text.setStringValue_(label)
    text.setBezeled_(False)
    text.setDrawsBackground_(False)
    text.setEditable_(False)
    text.setSelectable_(False)
    control.setFrame_(A.NSMakeRect(228, y, 190 if isinstance(control, A.NSSlider) else width - 246, 26))
    return text, control


def show_settings(controller, sampler=None, app_delegate=None):
    config = controller.config
    alert = A.NSAlert.alloc().init()
    alert.setMessageText_("Local AI Settings")
    alert.setInformativeText_(f"{config.preset} / {config.model}: {controller.model_status}. "
                              f"Estimated allocation: {estimate_model_allocation_gb(config):.2f} GB. "
                              "RAM budget is monitored; it is not a guaranteed hard memory limit.")
    view = A.NSView.alloc().initWithFrame_(A.NSMakeRect(0, 0, 500, 500))
    controls = {}
    slider_targets = []
    rows = (
        ("Model", "model", ("Qwen3 1.7B", "Qwen3 4B Instruct 2507")),
        ("RAM budget (GB)", "ram", None),
        ("CPU threads", "threads", None),
        ("GPU mode", "gpu", ("CPU only", "Full Metal", "Partial offloading")),
        ("Partial GPU layers", "layers", None),
        ("Context length", "context", ("1024", "2048", "4096", "8192")),
        ("Maximum generated tokens", "generated", None),
        ("Request timeout (seconds)", "timeout", None),
        ("Idle unload (seconds; 0 = immediate)", "idle", None),
    )
    cpu_limit = max(1, int(__import__("os").cpu_count() or 1))
    for i, (label, key, choices) in enumerate(rows):
        y = 455 - i * 38
        if key == "ram":
            control = A.NSSlider.alloc().initWithFrame_(A.NSMakeRect(0, 0, 200, 24))
            control.setMinValue_(1); control.setMaxValue_(10); control.setNumberOfTickMarks_(19)
            control.setAllowsTickMarkValuesOnly_(True); control.setFloatValue_(max(1, min(10, config.ram_budget_gb)))
        elif key == "threads":
            control = A.NSSlider.alloc().initWithFrame_(A.NSMakeRect(0, 0, 200, 24))
            control.setMinValue_(1); control.setMaxValue_(cpu_limit); control.setNumberOfTickMarks_(cpu_limit)
            control.setAllowsTickMarkValuesOnly_(True); control.setIntegerValue_(min(cpu_limit, config.cpu_threads))
        elif key == "layers":
            control = A.NSTextField.alloc().initWithFrame_(A.NSMakeRect(0, 0, 200, 26))
            control.setStringValue_(str(config.gpu_offload_layers if config.gpu_offload_layers > 0 else 1))
        elif choices:
            control = A.NSPopUpButton.alloc().initWithFrame_pullsDown_(A.NSMakeRect(0, 0, 200, 26), False)
            control.addItemsWithTitles_(list(choices))
            selected = {
                "model": "Qwen3 1.7B" if config.model == "qwen3-1.7b" else "Qwen3 4B Instruct 2507",
                "gpu": "CPU only" if not config.gpu_acceleration else "Full Metal" if config.gpu_offload_layers == -1 else "Partial offloading",
                "context": str(config.context_tokens) if config.context_tokens in (1024, 2048, 4096, 8192) else "4096",
            }[key]
            control.selectItemWithTitle_(selected)
        else:
            control = A.NSTextField.alloc().initWithFrame_(A.NSMakeRect(0, 0, 200, 26))
            value = {"generated": config.max_generated_tokens, "timeout": config.request_timeout_seconds,
                     "idle": config.idle_unload_seconds}[key]
            control.setStringValue_(str(value))
        name, control = _control_row(label, control, y)
        view.addSubview_(name); view.addSubview_(control); controls[key] = control
        if key in ("ram", "threads"):
            value = A.NSTextField.alloc().initWithFrame_(A.NSMakeRect(425, y, 58, 24))
            value.setBezeled_(False); value.setDrawsBackground_(False); value.setEditable_(False)
            value.setStringValue_(f"{config.ram_budget_gb:.1f} GB" if key == "ram" else str(min(cpu_limit, config.cpu_threads)))
            view.addSubview_(value)
            target = _SliderValueTarget.alloc().init()
            target.value_label = value
            control.setTag_(1 if key == "ram" else 2)
            control.setTarget_(target); control.setAction_("sliderChanged:")
            slider_targets.append(target)

    checks = {}
    for key, label, checked, y in (
        ("low_power", "Restrict in Low Power Mode", config.restrict_low_power_mode, 68),
        ("pressure", "Restrict during memory pressure", config.restrict_system_memory_pressure, 38),
    ):
        button = A.NSButton.alloc().initWithFrame_(A.NSMakeRect(18, y, 460, 22))
        button.setButtonType_(A.NSSwitchButton); button.setTitle_(label)
        button.setState_(A.NSControlStateValueOn if checked else A.NSControlStateValueOff)
        view.addSubview_(button); checks[key] = button

    alert.setAccessoryView_(view)
    alert.addButtonWithTitle_("Apply")
    alert.addButtonWithTitle_("Cancel")
    alert.addButtonWithTitle_("Restore defaults")
    while True:
        answer = alert.runModal()
        if answer == A.NSAlertThirdButtonReturn:
            defaults = AIResourceConfig(enabled=config.enabled)
            _apply_defaults(controller, defaults, app_delegate)
            return
        if answer != A.NSAlertFirstButtonReturn:
            return
        try:
            gpu_title = str(controls["gpu"].titleOfSelectedItem())
            gpu = {"CPU only": (False, 0), "Full Metal": (True, -1),
                   "Partial offloading": (True, int(controls["layers"].stringValue()))}[gpu_title]
            updated = AIResourceConfig(
                enabled=config.enabled, preset="Custom",
                model="qwen3-1.7b" if str(controls["model"].titleOfSelectedItem()) == "Qwen3 1.7B" else "qwen3-4b-instruct-2507",
                ram_budget_gb=round(float(controls["ram"].floatValue()) * 2) / 2,
                cpu_threads=int(controls["threads"].integerValue()), gpu_acceleration=gpu[0], gpu_offload_layers=gpu[1],
                context_tokens=int(controls["context"].titleOfSelectedItem()),
                max_generated_tokens=int(controls["generated"].stringValue()),
                request_timeout_seconds=float(controls["timeout"].stringValue()),
                idle_unload_seconds=float(controls["idle"].stringValue()),
                restrict_low_power_mode=checks["low_power"].state() == A.NSControlStateValueOn,
                restrict_system_memory_pressure=checks["pressure"].state() == A.NSControlStateValueOn,
            ).validate()
            req = estimate_model_allocation_gb(updated)
            if updated.ram_budget_gb < req:
                _notice("Insufficient monitored budget", f"Estimated allocation is {req:.1f} GB; increase the monitored budget.")
                continue
            apply_settings_async(controller, updated, app_delegate)
            return
        except Exception as exc:
            _notice("Settings not applied", str(exc))


def _apply_defaults(controller, config, app_delegate):
    apply_settings_async(controller, config, app_delegate)


def apply_settings_async(controller, config, app_delegate=None):
    """Keep AppKit responsive while a settings update waits for active IPC."""
    future = controller.apply_config_async(config)

    def completed(done):
        try:
            done.result()
        except Exception as exc:
            AppHelper.callAfter(_notice, "AI settings not applied", str(exc))
        if app_delegate is not None:
            AppHelper.callAfter(app_delegate._refresh_ai_menu)

    future.add_done_callback(completed)
    return future


def show_resources(controller, sampler=None):
    alert = A.NSAlert.alloc().init()
    alert.setMessageText_("AI Resource Usage")
    alert.addButtonWithTitle_("Close")
    field = A.NSTextField.alloc().initWithFrame_(A.NSMakeRect(0, 0, 500, 240))
    field.setBezeled_(False); field.setDrawsBackground_(False); field.setEditable_(False)
    alert.setAccessoryView_(field)

    snapshots = {"value": None}
    stop_sampling = threading.Event()

    def sample_in_background():
        while not stop_sampling.is_set():
            try:
                snapshots["value"] = sampler.snapshot(controller.worker.pid) if sampler else None
            except Exception:
                snapshots["value"] = None
            stop_sampling.wait(1.0)

    sampler_thread = threading.Thread(target=sample_in_background, name="kitty-ai-usage-sampler", daemon=True)
    sampler_thread.start()

    def update(timer):
        worker = controller.worker
        snap = snapshots["value"]
        cfg = controller.config
        allocation = estimate_model_allocation_gb(cfg)
        process = snap["worker"] if snap else None
        active_profile = getattr(controller, "active_profile_name", None) or "none (idle)"
        text = [f"State: {controller.state.value}",
                f"Operating mode: {getattr(controller, 'effective_mode', cfg.preset)}",
                f"Model: {cfg.model} (CPU-only adaptive)",
                f"Active profile: {active_profile}",
                f"Model status: {controller.model_status}",
                f"Max RAM budget: {cfg.ram_budget_gb:.1f} GB (1.5 GB system reserve)",
                f"Max CPU threads: {cfg.cpu_threads} | Max context: {cfg.context_tokens}",
                f"Estimated model allocation: {allocation:.2f} GB"]
        if process:
            text.extend((f"Worker PID/status: {worker.pid} / {process.get('status')}",
                         f"RSS (measured): {process.get('rss_bytes') / 1024**3:.2f} GB" if process.get("rss_bytes") is not None else "RSS: unavailable",
                         f"Physical footprint ({process.get('footprint_source') or 'source unknown'}): {process.get('physical_footprint_bytes') / 1024**3:.2f} GB" if process.get("physical_footprint_bytes") is not None else "Physical footprint: unavailable",
                         f"CPU: {process.get('cpu_percent')}%" if process.get("cpu_percent") is not None else "CPU: unavailable"))
        else:
            text.append("Worker: not running")
        if snap:
            available = snap["system_available_memory_bytes"]
            text.extend((f"Total physical memory: {snap['total_physical_memory_bytes'] / 1024**3:.2f} GB (measured)",
                         (f"System-wide available memory estimate: {available / 1024**3:.2f} GB"
                          if available is not None else "System-wide available memory: unavailable"),
                         f"Process-available memory estimate: {snap['process_available_memory_bytes'] / 1024**3:.2f} GB",
                         f"Memory pressure: {snap['memory_pressure']} ({snap['memory_pressure_kind']})",
                         f"Thermal state: {snap['thermal_state']}", f"Low Power Mode: {snap['low_power_mode']}"))
        text.extend((f"Uptime: {worker.uptime_seconds:.0f} seconds",
                     f"Idle unload in: {worker.idle_seconds_remaining:.0f} seconds"))
        field.setStringValue_("\n".join(text))

    timer = F.NSTimer.scheduledTimerWithTimeInterval_repeats_block_(1.0, True, update)
    try:
        update(None)
        alert.runModal()
    finally:
        stop_sampling.set()
        timer.invalidate()
        sampler_thread.join(timeout=0.25)


def _notice(title, body):
    alert = A.NSAlert.alloc().init()
    alert.setMessageText_(title); alert.setInformativeText_(body); alert.addButtonWithTitle_("OK")
    alert.runModal()
