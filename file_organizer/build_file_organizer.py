"""Build and ad-hoc sign the separate sandboxed CursorKittyFileOrganizer.app (v0.10)."""
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path(__file__).resolve().parent
DOC_ASSISTANT = ROOT / "document_assistant"
OUT = SOURCE / "build" / "CursorKittyFileOrganizer.app"
BUNDLE_ID = "local.cursorkitty.fileorganizer"

ENTITLEMENTS = {
    "com.apple.security.app-sandbox": True,
    "com.apple.security.files.bookmarks.app-scope": True,
    "com.apple.security.files.user-selected.read-write": True,
}


def run(args, timeout=120):
    return subprocess.run([str(x) for x in args], check=True, capture_output=True, timeout=timeout)


def verify_entitlements(bundle: Path, expected: dict):
    run(["/usr/bin/codesign", "--verify", "--strict", "--deep", bundle])
    info = run(["/usr/bin/codesign", "-d", "--entitlements", "-", "--xml", bundle])
    raw = info.stdout + info.stderr
    match = re.search(rb"<\?xml.*?</plist>", raw, re.S)
    if not match or plistlib.loads(match.group()) != expected:
        raise RuntimeError(f"{bundle.name} entitlements mismatch: expected {sorted(expected)}")


def build():
    if sys.platform != "darwin":
        raise RuntimeError("CursorKittyFileOrganizer must be built and signed on macOS.")
    if OUT.exists():
        shutil.rmtree(OUT)

    clang = subprocess.run(["/usr/bin/xcrun", "--find", "clang"], check=True, capture_output=True, text=True).stdout.strip()
    sdk = subprocess.run(["/usr/bin/xcrun", "--sdk", "macosx", "--show-sdk-path"], check=True, capture_output=True, text=True).stdout.strip()

    macos = OUT / "Contents" / "MacOS"
    macos.mkdir(parents=True)

    run([
        clang, "-isysroot", sdk, "-fobjc-arc", "-O2", "-Wall", "-Wextra", "-Werror",
        "-I", DOC_ASSISTANT,
        "-framework", "AppKit",
        "-framework", "Foundation",
        "-framework", "UniformTypeIdentifiers",
        SOURCE / "main.m",
        DOC_ASSISTANT / "file_ops.m",
        DOC_ASSISTANT / "folder_mapping.m",
        DOC_ASSISTANT / "hybrid_classifier.m",
        "-o", macos / "CursorKittyFileOrganizer",
    ])
    (OUT / "Contents" / "Info.plist").write_bytes(plistlib.dumps({
        "CFBundleIdentifier": BUNDLE_ID,
        "CFBundleName": "CursorKittyFileOrganizer",
        "CFBundleExecutable": "CursorKittyFileOrganizer",
        "CFBundlePackageType": "APPL",
        "CFBundleVersion": "10",
        "CFBundleShortVersionString": "0.10.0",
        "LSApplicationCategoryType": "public.app-category.utilities",
        "NSHighResolutionCapable": True,
    }))
    ent_path = SOURCE / "build" / "file-organizer-entitlements.plist"
    ent_path.write_bytes(plistlib.dumps(ENTITLEMENTS))
    try:
        run(["/usr/bin/codesign", "--force", "--sign", "-", "--entitlements", ent_path, OUT])
    finally:
        ent_path.unlink(missing_ok=True)
    verify_entitlements(OUT, ENTITLEMENTS)
    return OUT


if __name__ == "__main__":
    print(build())
