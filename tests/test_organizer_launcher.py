"""Regression tests for Kitty -> CursorKittyFileOrganizer launch integration (v0.11)."""
from pathlib import Path
import plistlib
import tempfile
import types
import unittest

from kitty.organizer_launcher import (
    EXPECTED_ORGANIZER_ENTITLEMENTS,
    ORGANIZER_BUNDLE_ID,
    ORGANIZER_BUNDLE_PATH,
    ORGANIZER_EXECUTABLE,
    launch_or_activate_organizer,
    validate_organizer_bundle,
    validate_running_organizer,
    verify_organizer_entitlements,
)


def _make_fake_bundle(root: Path, bundle_id: str = ORGANIZER_BUNDLE_ID) -> Path:
    bundle = root / "CursorKittyFileOrganizer.app"
    macos = bundle / "Contents" / "MacOS"
    macos.mkdir(parents=True)
    (bundle / "Contents" / "Info.plist").write_bytes(
        plistlib.dumps({"CFBundleIdentifier": bundle_id})
    )
    exe = macos / ORGANIZER_EXECUTABLE
    exe.write_bytes(b"#!/bin/sh\nexit 0\n")
    exe.chmod(0o755)
    return bundle


def _mock_codesign_exact(entitlements: dict):
    xml = b'<?xml version="1.0" encoding="UTF-8"?>' + plistlib.dumps(entitlements).split(b"?>", 1)[1]

    def _run(cmd, **kw):
        if "--entitlements" in cmd:
            return types.SimpleNamespace(returncode=0, stdout=xml, stderr=b"")
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")

    return _run


class FakeRunningApp:
    def __init__(self, terminated: bool = False, bundle_id: str = ORGANIZER_BUNDLE_ID, path: Path | None = None):
        self.terminated = terminated
        self.bid = bundle_id
        self.path = path
        self.activate_calls = 0

    def isTerminated(self) -> bool:
        return self.terminated

    def bundleIdentifier(self) -> str:
        return self.bid

    def bundleURL(self):
        if self.path is None:
            return None
        return types.SimpleNamespace(path=lambda: str(self.path))

    def activateWithOptions_(self, opts: int) -> bool:
        self.activate_calls += 1
        return True


class OrganizerLauncherTests(unittest.TestCase):
    def test_menu_integration_present_in_app(self):
        app_src = (Path(__file__).resolve().parents[1] / "kitty" / "app.py").read_text(encoding="utf-8")
        self.assertIn('("Organize Files…", "openFileOrganizer:")', app_src)
        self.assertIn("def openFileOrganizer_(self, sender):", app_src)
        self.assertIn("launch_or_activate_organizer()", app_src)

    def test_launch_valid_bundle_calls_native_launcher_once(self):
        with tempfile.TemporaryDirectory() as td:
            bundle = _make_fake_bundle(Path(td))
            launched = []
            cs = _mock_codesign_exact(EXPECTED_ORGANIZER_ENTITLEMENTS)
            result = launch_or_activate_organizer(
                bundle_path=bundle,
                running_apps_fn=lambda _bid: [],
                validator=lambda p: validate_organizer_bundle(p, run_codesign=cs),
                launcher_fn=lambda p: launched.append(p),
            )
            self.assertTrue(result["ok"])
            self.assertEqual(result["action"], "launched")
            self.assertEqual(launched, [bundle])

    def test_reuses_existing_running_instance_without_duplicate_launch(self):
        with tempfile.TemporaryDirectory() as td:
            bundle = _make_fake_bundle(Path(td))
            existing = FakeRunningApp(terminated=False, path=bundle)
            launched = []
            result = launch_or_activate_organizer(
                bundle_path=bundle,
                running_apps_fn=lambda _bid: [existing],
                validator=lambda _p: (True, "OK"),
                launcher_fn=lambda p: launched.append(p),
            )
            self.assertTrue(result["ok"])
            self.assertEqual(result["action"], "activated")
            self.assertEqual(existing.activate_calls, 1)
            self.assertEqual(launched, [])

    def test_running_app_wrong_path_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            expected = _make_fake_bundle(Path(td))
            imposter = FakeRunningApp(terminated=False, path=Path(td) / "Imposter.app")
            ok, reason = validate_running_organizer(imposter, expected_bundle_path=expected)
            self.assertFalse(ok)
            self.assertIn("mismatch", reason.lower())

    def test_unexpected_network_entitlement_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            bundle = _make_fake_bundle(Path(td))
            bad_ent = dict(EXPECTED_ORGANIZER_ENTITLEMENTS)
            bad_ent["com.apple.security.network.client"] = True
            ok, reason = verify_organizer_entitlements(bundle, run_codesign=_mock_codesign_exact(bad_ent))
            self.assertFalse(ok)
            self.assertIn("entitlements", reason.lower())

    def test_missing_bundle_returns_graceful_error(self):
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "DoesNotExist.app"
            launched = []
            result = launch_or_activate_organizer(
                bundle_path=missing,
                running_apps_fn=lambda _bid: [],
                launcher_fn=lambda p: launched.append(p),
            )
            self.assertFalse(result["ok"])
            self.assertEqual(result["action"], "error")
            self.assertIn("not found", result["message"].lower())
            self.assertEqual(launched, [])

    def test_symlink_bundle_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            real = _make_fake_bundle(Path(td))
            link = Path(td) / "LinkOrganizer.app"
            link.symlink_to(real)
            ok, reason = validate_organizer_bundle(link)
            self.assertFalse(ok)
            self.assertIn("symlink", reason.lower())

    def test_wrong_bundle_id_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            bundle = _make_fake_bundle(Path(td), bundle_id="com.example.imposter")
            ok, reason = validate_organizer_bundle(bundle)
            self.assertFalse(ok)
            self.assertIn("bundle identifier", reason.lower())

    def test_failed_codesign_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            bundle = _make_fake_bundle(Path(td))
            bad_codesign = lambda *a, **kw: types.SimpleNamespace(returncode=1, stdout="", stderr="invalid signature")
            ok, reason = validate_organizer_bundle(bundle, run_codesign=bad_codesign)
            self.assertFalse(ok)
            self.assertIn("signature", reason.lower())

    def test_async_launch_error_handled(self):
        with tempfile.TemporaryDirectory() as td:
            bundle = _make_fake_bundle(Path(td))
            seen = []

            def failing_launcher(_p):
                raise RuntimeError("LSOpen failed")

            result = launch_or_activate_organizer(
                bundle_path=bundle,
                running_apps_fn=lambda _bid: [],
                validator=lambda _p: (True, "OK"),
                launcher_fn=failing_launcher,
                on_async_error=lambda e: seen.append(e),
            )
            self.assertFalse(result["ok"])
            self.assertEqual(result["action"], "error")
            self.assertIn("LSOpen failed", result["message"])

    def test_real_built_organizer_bundle_and_entitlements_validate(self):
        if not ORGANIZER_BUNDLE_PATH.exists():
            self.skipTest("CursorKittyFileOrganizer.app not built in this environment")
        ok, reason = validate_organizer_bundle(ORGANIZER_BUNDLE_PATH)
        self.assertTrue(ok, reason)


if __name__ == "__main__":
    unittest.main()
