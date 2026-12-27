"""Tests for UI/paste/browse/character-switch/vision fixes."""
import ast
from pathlib import Path
import unittest
import numpy as np

from kitty.assistant import intent, plan, merge_unique_basenames
from kitty.vision import detect_lines_from_gray, merge_platforms, VisionTracker

ROOT = Path(__file__).resolve().parents[1]


class AssistantAndSwitchTests(unittest.TestCase):
    def test_cat_switching_intents(self):
        self.assertEqual(intent("Shadow"), "shadow")
        self.assertEqual(intent("switch to snow!"), "snow")
        self.assertEqual(intent("change kitty?"), "toggle_cat")
        self.assertEqual(intent("Play"), "play")

    def test_merge_unique_basenames_strips_paths_and_dedupes(self):
        merged = merge_unique_basenames(
            "lecture_1.pdf\n",
            ["/Users/test/Desktop/lecture_1.pdf", "/Users/test/Downloads/invoice_2026.pdf", ".hidden"],
        )
        self.assertEqual(merged, "lecture_1.pdf\ninvoice_2026.pdf")
        folders = [item.folder for item in plan(merged)]
        self.assertEqual(folders, ["Study / Research", "Finance"])

    def test_app_and_ui_have_edit_menu_browse_and_switch(self):
        app_src = (ROOT / "kitty" / "app.py").read_text(encoding="utf-8")
        ui_src = (ROOT / "kitty" / "assistant_ui.py").read_text(encoding="utf-8")
        ast.parse(app_src)
        ast.parse(ui_src)
        self.assertIn("setMainMenu_", app_src)
        self.assertIn('"paste:"', app_src)
        self.assertIn("toggleCharacter_", app_src)
        self.assertIn("NSOpenPanel", ui_src)
        self.assertIn("NSPasteboard", ui_src)
        self.assertIn("Browse files", ui_src)


class VisionDetectionTests(unittest.TestCase):
    def test_detects_dark_mode_subtle_divider_and_ignores_vertical_lines(self):
        # Dark mode canvas (intensity 28) with a subtle horizontal divider (intensity 55)
        # and a bright vertical border that should be ignored.
        gray = np.full((600, 1000), 28, dtype=np.uint8)
        gray[200:202, 100:700] = 56       # subtle dark-mode horizontal divider (delta=28)
        gray[50:550, 800:803] = 200       # bright vertical bar (must be ignored)

        ledges = detect_lines_from_gray(gray, scale_x=0.5, scale_y=0.5, min_length=80.0)
        self.assertEqual(len(ledges), 1, ledges)
        self.assertAlmostEqual(ledges[0]["y"], 100.5, delta=2.0)
        self.assertLessEqual(ledges[0]["left"], 55.0)
        self.assertGreaterEqual(ledges[0]["right"], 345.0)

    def test_detects_light_mode_divider_with_offset(self):
        gray = np.full((400, 800), 245, dtype=np.uint8)
        gray[150:152, 80:620] = 205       # subtle light-mode grey divider (delta=40)
        ledges = detect_lines_from_gray(gray, scale_x=1.0, scale_y=1.0, offset_x=10.0, offset_y=20.0)
        self.assertEqual(len(ledges), 1, ledges)
        self.assertAlmostEqual(ledges[0]["y"], 170.5, delta=2.0)
        self.assertAlmostEqual(ledges[0]["left"], 90.0, delta=6.0)
        self.assertAlmostEqual(ledges[0]["right"], 630.0, delta=6.0)

    def test_merge_and_tracker_stability(self):
        merged = merge_platforms([
            {"left": 50.0, "right": 200.0, "y": 300.0},
            {"left": 208.0, "right": 400.0, "y": 302.0},
        ])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["left"], 50.0)
        self.assertEqual(merged[0]["right"], 400.0)

        tracker = VisionTracker()
        tracker.update(merged)
        self.assertEqual(tracker.snapshot(), [])   # requires 2 sightings
        tracker.update(merged)
        snap = tracker.snapshot()
        self.assertEqual(len(snap), 1)
        tracker.update([])
        self.assertEqual(len(tracker.snapshot()), 1)  # survives 1 miss
        tracker.update([])
        self.assertEqual(tracker.snapshot(), [])      # dropped after 2 misses


if __name__ == "__main__":
    unittest.main()
