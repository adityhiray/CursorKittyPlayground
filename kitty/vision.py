"""Primary-display horizontal line detector for CursorKitty (macOS Retina + Dark/Light Mode)."""
import os
import sys
import threading
import cv2
import numpy as np


def has_screen_permission() -> bool:
    """Return True if macOS Screen Recording permission is currently granted."""
    if sys.platform != "darwin":
        return False
    try:
        import Quartz as Q
        return bool(Q.CGPreflightScreenCaptureAccess())
    except Exception:
        return False


def merge_platforms(platforms, y_tolerance=6.0, x_gap=14.0):
    """Merge nearby overlapping horizontal segments into continuous ledges."""
    merged = []
    for p in sorted(platforms, key=lambda item: (item["y"], item["left"])):
        for existing in merged:
            same_height = abs(existing["y"] - p["y"]) <= y_tolerance
            overlaps = (
                p["left"] <= existing["right"] + x_gap
                and p["right"] >= existing["left"] - x_gap
            )
            if same_height and overlaps:
                existing["left"] = min(existing["left"], p["left"])
                existing["right"] = max(existing["right"], p["right"])
                existing["y"] = (existing["y"] + p["y"]) * 0.5
                break
        else:
            merged.append(dict(left=float(p["left"]), right=float(p["right"]), y=float(p["y"])))
    return merged


def detect_lines_from_gray(
    gray,
    scale_x=1.0,
    scale_y=1.0,
    offset_x=0.0,
    offset_y=0.0,
    min_length=80.0,
    max_tilt=3.0,
):
    """Detect horizontal UI dividers from a grayscale frame (Dark Mode & Light Mode friendly).

    Uses horizontal-dominant vertical gradients (|dy| > 1.8 * |dx|) so subtle 1px
    dividers in dark or light apps are detected while text glyphs and vertical
    borders are suppressed.
    """
    if gray is None or gray.size == 0:
        return []

    # Gentle horizontal-only smoothing preserves sharp vertical steps (horizontal lines).
    smooth = cv2.GaussianBlur(gray, (3, 1), 0)

    # Vertical gradient (detects horizontal edges) vs horizontal gradient (vertical edges / text).
    gy = np.abs(cv2.Sobel(smooth, cv2.CV_16S, 0, 1, ksize=3))
    gx = np.abs(cv2.Sobel(smooth, cv2.CV_16S, 1, 0, ksize=3))

    # Low threshold (20) catches subtle Dark Mode dividers; ratio filter drops noisy text.
    horiz_grad = (gy >= 20) & (gy > (gx * 1.8))

    # Combine with sensitive Canny edges constrained to horizontal dominance.
    canny = cv2.Canny(smooth, 25, 80) > 0
    edge_mask = ((horiz_grad) | (canny & (gy > gx))).astype(np.uint8) * 255

    # Bridge tiny 1-2px horizontal gaps without merging vertically adjacent lines.
    kernel = cv2.getStructuringElement(cv2.MORPH_RECT, (5, 1))
    edge_mask = cv2.morphologyEx(edge_mask, cv2.MORPH_CLOSE, kernel)

    px_min_len = max(40, int(round(min_length / max(scale_x, 1e-6))))
    px_max_gap = max(6, int(round(10.0 / max(scale_x, 1e-6))))
    px_threshold = max(40, int(round(px_min_len * 0.55)))

    lines = cv2.HoughLinesP(
        edge_mask,
        rho=1,
        theta=np.pi / 180.0,
        threshold=px_threshold,
        minLineLength=px_min_len,
        maxLineGap=px_max_gap,
    )
    if lines is None:
        return []

    raw_platforms = []
    for x1, y1, x2, y2 in lines.reshape(-1, 4):
        sx1, sy1 = float(x1) * scale_x + offset_x, float(y1) * scale_y + offset_y
        sx2, sy2 = float(x2) * scale_x + offset_x, float(y2) * scale_y + offset_y
        if abs(sy2 - sy1) > max_tilt:
            continue
        left, right = (sx1, sx2) if sx1 <= sx2 else (sx2, sx1)
        if right - left < min_length:
            continue
        raw_platforms.append({
            "left": left,
            "right": right,
            "y": (sy1 + sy2) * 0.5,
        })

    return merge_platforms(raw_platforms)


def detect_platforms(min_length=80.0):
    """Capture the primary macOS display and return detected horizontal ledges."""
    if sys.platform == "darwin" and not has_screen_permission():
        raise PermissionError(
            "macOS Screen Recording permission is not granted for the host app (Terminal/VS Code)."
        )

    import mss

    with mss.MSS() as sct:
        monitor = sct.monitors[1]
        shot = sct.grab(monitor)
        screen = np.asarray(shot)

    gray = cv2.cvtColor(screen, cv2.COLOR_BGRA2GRAY)
    img_h, img_w = gray.shape

    # Prefer exact Quartz primary display bounds on macOS so Retina scaling matches KittyView.
    disp_w = float(monitor["width"])
    disp_h = float(monitor["height"])
    offset_x = float(monitor["left"])
    offset_y = float(monitor["top"])
    if sys.platform == "darwin":
        try:
            import Quartz as Q
            bounds = Q.CGDisplayBounds(Q.CGMainDisplayID())
            if bounds.size.width > 0 and bounds.size.height > 0:
                disp_w = float(bounds.size.width)
                disp_h = float(bounds.size.height)
                offset_x = float(bounds.origin.x)
                offset_y = float(bounds.origin.y)
        except Exception:
            pass

    scale_x = disp_w / float(img_w)
    scale_y = disp_h / float(img_h)
    return detect_lines_from_gray(
        gray,
        scale_x=scale_x,
        scale_y=scale_y,
        offset_x=offset_x,
        offset_y=offset_y,
        min_length=min_length,
    )


class VisionTracker:
    """Background tracker that stabilizes horizontal line ledges across scans."""

    def __init__(self, interval=0.35, min_length=80.0):
        self.interval = float(interval)
        self.min_length = float(min_length)
        self.platforms = []
        self.lock = threading.Lock()
        self.stopped = threading.Event()
        self.enabled = threading.Event()
        self.enabled.set()
        self.tracks = {}
        self.next_id = 0
        self.permission_granted = None
        self.last_raw_count = 0
        self.last_error = None
        self._warned_permission = False
        self.thread = None

    def start(self):
        if os.getenv("KITTY_VISION") == "0":
            self.enabled.clear()
            print("Vision: disabled via KITTY_VISION=0 (window tops & floor only).", flush=True)
            return
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        while not self.stopped.is_set():
            if not self.enabled.is_set():
                with self.lock:
                    self.tracks.clear()
                    self.platforms = []
                    self.last_raw_count = 0
                self.stopped.wait(0.4)
                continue

            if sys.platform == "darwin":
                permitted = has_screen_permission()
                self.permission_granted = permitted
                if not permitted:
                    with self.lock:
                        self.tracks.clear()
                        self.platforms = []
                        self.last_raw_count = 0
                        self.last_error = (
                            "Screen Recording permission not granted for Terminal/VS Code."
                        )
                    if not self._warned_permission:
                        self._warned_permission = True
                        print(
                            "Vision: Screen Recording permission is OFF for this host app. "
                            "Only window tops and floor are active. Enable Screen Recording for "
                            "Terminal/VS Code in System Settings > Privacy & Security, then restart it.",
                            flush=True,
                        )
                    self.stopped.wait(2.0)
                    continue
                elif self._warned_permission:
                    self._warned_permission = False
                    print("Vision: Screen Recording permission detected; line detection active.", flush=True)

            try:
                detected = detect_platforms(min_length=self.min_length)
                self.last_raw_count = len(detected)
                self.last_error = None
                self.update(detected)
            except Exception as error:
                self.last_error = f"{type(error).__name__}: {error}"
                with self.lock:
                    self.platforms = []
                print("Vision error:", self.last_error, flush=True)

            self.stopped.wait(self.interval)

    def update(self, detected):
        for track in self.tracks.values():
            track["missed"] += 1

        for p in detected:
            best_id = None
            best_score = None
            for ident, track in self.tracks.items():
                if track["missed"] != 1:
                    continue
                dy = abs(p["y"] - track["y"])
                if dy > 7.0:
                    continue
                overlap = min(p["right"], track["right"]) - max(p["left"], track["left"])
                if overlap < 35.0:
                    continue
                score = dy * 4.0 + abs(p["left"] - track["left"]) + abs(p["right"] - track["right"])
                if best_score is None or score < best_score:
                    best_score = score
                    best_id = ident

            if best_id is None:
                self.next_id += 1
                self.tracks[self.next_id] = {
                    "left": float(p["left"]),
                    "right": float(p["right"]),
                    "y": float(p["y"]),
                    "seen": 1,
                    "missed": 0,
                }
            else:
                track = self.tracks[best_id]
                track["left"] = float(p["left"])
                track["right"] = float(p["right"])
                track["y"] = (track["y"] + float(p["y"])) * 0.5
                track["seen"] += 1
                track["missed"] = 0

        self.tracks = {
            k: v for k, v in self.tracks.items() if v["missed"] < 2
        }

        with self.lock:
            self.platforms = [
                {"id": f"vision_{k}", **v}
                for k, v in self.tracks.items()
                if v["seen"] >= 2
            ]

    def snapshot(self):
        with self.lock:
            return [p.copy() for p in self.platforms]

    def diagnostics(self) -> dict:
        with self.lock:
            active = len(self.platforms)
        return {
            "enabled": self.enabled.is_set(),
            "permission_granted": self.permission_granted,
            "raw_lines": self.last_raw_count,
            "active_ledges": active,
            "last_error": self.last_error,
        }

    def stop(self):
        self.stopped.set()


if __name__ == "__main__":
    print("Screen Recording granted:", has_screen_permission())
    if has_screen_permission():
        found = detect_platforms()
        print("Detected horizontal ledges:", len(found))
        for item in found[:20]:
            print(" ", item)
