"""Launch or activate the separate sandboxed CursorKittyFileOrganizer.app.

Keeps Kitty strictly separated from the File Organizer:
- Never reads document contents, enumerates user directories, or accesses bookmarks.
- Never passes document contents, URLs, arguments, or filesystem permissions.
- Never downloads or installs anything automatically.
- Verifies exact permitted sandbox entitlements, signature, and running app path.
"""
from __future__ import annotations

from pathlib import Path
import plistlib
import re
import subprocess


ORGANIZER_BUNDLE_ID = "local.cursorkitty.fileorganizer"
ORGANIZER_EXECUTABLE = "CursorKittyFileOrganizer"
ORGANIZER_BUNDLE_PATH = (
    Path(__file__).resolve().parents[1]
    / "file_organizer"
    / "build"
    / "CursorKittyFileOrganizer.app"
)
EXPECTED_ORGANIZER_ENTITLEMENTS = {
    "com.apple.security.app-sandbox": True,
    "com.apple.security.files.bookmarks.app-scope": True,
    "com.apple.security.files.user-selected.read-write": True,
}


def verify_organizer_entitlements(
    bundle_path: Path,
    run_codesign=subprocess.run,
) -> tuple[bool, str]:
    """Verify the bundle carries ONLY the exact permitted sandbox entitlements."""
    try:
        res = run_codesign(
            ["/usr/bin/codesign", "-d", "--entitlements", "-", "--xml", str(bundle_path)],
            check=False,
            capture_output=True,
            timeout=15,
        )
    except Exception as exc:
        return False, f"Refused: entitlement inspection failed ({exc})."
    raw = (res.stdout or b"") + (res.stderr or b"")
    if isinstance(raw, str):
        raw = raw.encode("utf-8", errors="replace")
    if res.returncode != 0:
        return False, "Refused: could not read organizer entitlements."
    match = re.search(rb"<\?xml.*?</plist>", raw, re.S)
    if not match:
        return False, "Refused: organizer entitlements plist missing."
    try:
        ent = plistlib.loads(match.group())
    except Exception as exc:
        return False, f"Refused: malformed organizer entitlements ({exc})."
    if ent != EXPECTED_ORGANIZER_ENTITLEMENTS:
        return (
            False,
            f"Refused: unexpected organizer entitlements {sorted(ent.keys())} "
            f"(expected {sorted(EXPECTED_ORGANIZER_ENTITLEMENTS.keys())}).",
        )
    return True, "OK"


def validate_organizer_bundle(
    bundle_path: Path = ORGANIZER_BUNDLE_PATH,
    run_codesign=subprocess.run,
) -> tuple[bool, str]:
    """Verify signature, bundle ID, layout, and exact sandbox entitlements."""
    path = Path(bundle_path)
    if path.is_symlink():
        return False, f"Refused: organizer bundle path is a symlink ({path})."
    if not path.exists() or not path.is_dir():
        return (
            False,
            "CursorKittyFileOrganizer.app was not found. "
            "Build it locally with: python file_organizer/build_file_organizer.py",
        )
    info_plist = path / "Contents" / "Info.plist"
    executable = path / "Contents" / "MacOS" / ORGANIZER_EXECUTABLE
    if info_plist.is_symlink() or not info_plist.is_file():
        return False, "Refused: organizer Info.plist is missing or invalid."
    if executable.is_symlink() or not executable.is_file():
        return False, "Refused: organizer executable is missing or invalid."
    try:
        info = plistlib.loads(info_plist.read_bytes())
    except Exception as exc:
        return False, f"Refused: could not read organizer Info.plist ({exc})."
    bundle_id = info.get("CFBundleIdentifier")
    if bundle_id != ORGANIZER_BUNDLE_ID:
        return (
            False,
            f"Refused: unexpected bundle identifier {bundle_id!r} (expected {ORGANIZER_BUNDLE_ID!r}).",
        )
    try:
        res = run_codesign(
            ["/usr/bin/codesign", "--verify", "--strict", "--deep", str(path)],
            check=False,
            capture_output=True,
            text=True,
            timeout=15,
        )
    except Exception as exc:
        return False, f"Refused: code-signature verification failed ({exc})."
    if res.returncode != 0:
        detail = (res.stderr or res.stdout or "").strip()
        return False, f"Refused: invalid organizer code signature. {detail}".strip()
    ent_ok, ent_reason = verify_organizer_entitlements(path, run_codesign=run_codesign)
    if not ent_ok:
        return False, ent_reason
    return True, "OK"


def validate_running_organizer(app, expected_bundle_path: Path = ORGANIZER_BUNDLE_PATH) -> tuple[bool, str]:
    """Validate running app identity and expected canonical bundle path."""
    try:
        if bool(app.isTerminated()):
            return False, "terminated"
    except Exception:
        return False, "terminated"
    try:
        bid = str(app.bundleIdentifier()) if hasattr(app, "bundleIdentifier") else ORGANIZER_BUNDLE_ID
    except Exception:
        return False, "unreadable bundle identifier"
    if bid != ORGANIZER_BUNDLE_ID:
        return False, f"unexpected running bundle identifier: {bid}"
    if hasattr(app, "bundleURL"):
        try:
            url = app.bundleURL()
            app_path = Path(str(url.path())).resolve() if url is not None else None
        except Exception:
            return False, "unreadable running bundle path"
        expected = Path(expected_bundle_path).resolve()
        if app_path is not None and app_path != expected:
            return False, f"running app path mismatch: {app_path} != {expected}"
    return True, "OK"


def _default_running_apps(bundle_id: str):
    import AppKit as A

    return list(A.NSRunningApplication.runningApplicationsWithBundleIdentifier_(bundle_id))


def _default_native_launch(bundle_path: Path, on_error=None) -> None:
    import AppKit as A
    import Foundation as F

    url = F.NSURL.fileURLWithPath_isDirectory_(str(bundle_path), True)
    config = A.NSWorkspaceOpenConfiguration.configuration()
    config.setActivates_(True)
    # Handle asynchronous launch failures without silently ignoring them.
    def completion(running_app, error):
        if error is not None and on_error is not None:
            on_error(str(error.localizedDescription()))

    # Intentionally pass zero arguments, zero document URLs, and zero environment overrides.
    A.NSWorkspace.sharedWorkspace().openApplicationAtURL_configuration_completionHandler_(
        url, config, completion
    )


def launch_or_activate_organizer(
    bundle_path: Path = ORGANIZER_BUNDLE_PATH,
    running_apps_fn=None,
    validator=validate_organizer_bundle,
    launcher_fn=None,
    on_async_error=None,
) -> dict:
    """Reuse a verified running Organizer instance, or launch the signed bundle."""
    get_running = running_apps_fn or _default_running_apps
    do_launch = launcher_fn or _default_native_launch

    try:
        running = list(get_running(ORGANIZER_BUNDLE_ID) or [])
    except Exception:
        running = []

    for app in running:
        ok_run, _reason = validate_running_organizer(app, expected_bundle_path=bundle_path)
        if not ok_run:
            continue
        try:
            app.activateWithOptions_(2)  # NSApplicationActivateIgnoringOtherApps
        except Exception:
            pass
        return {
            "ok": True,
            "action": "activated",
            "message": "Brought existing CursorKittyFileOrganizer window to the front.",
        }

    valid, reason = validator(Path(bundle_path))
    if not valid:
        return {"ok": False, "action": "error", "message": reason}

    try:
        if launcher_fn is not None:
            do_launch(Path(bundle_path))
        else:
            do_launch(Path(bundle_path), on_error=on_async_error)
    except Exception as exc:
        return {
            "ok": False,
            "action": "error",
            "message": f"Could not launch CursorKittyFileOrganizer.app ({exc}).",
        }
    return {
        "ok": True,
        "action": "launched",
        "message": "Launched CursorKittyFileOrganizer.app as a separate sandboxed process.",
    }
