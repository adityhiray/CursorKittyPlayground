"""Compile and ad-hoc sign KittyAIWorker.app with minimal App Sandbox entitlements.

Produces:
    worker/build/KittyAIWorker.app

Entitlements:
    {"com.apple.security.app-sandbox": True}  (nothing else — no network, no file access)
"""
from pathlib import Path
import os
import plistlib
import re
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
BUNDLE_ID = "local.cursorkitty.aiworker"
ENTITLEMENTS = {"com.apple.security.app-sandbox": True}
DEFAULT_OUT = HERE / "build" / "KittyAIWorker.app"


def run(args, timeout=30):
    return subprocess.run(
        [str(x) for x in args],
        check=True,
        capture_output=True,
        timeout=timeout,
    )


def verify_signature(bundle: Path, expected_entitlements=ENTITLEMENTS):
    run(["/usr/bin/codesign", "--verify", "--strict", "--deep", bundle])
    result = run(["/usr/bin/codesign", "-d", "--entitlements", ":-", bundle])
    data = result.stdout + result.stderr
    match = re.search(rb"<\?xml.*?</plist>", data, re.S)
    if not match:
        raise RuntimeError("Could not verify sandbox entitlements on worker bundle.")
    actual = plistlib.loads(match.group())
    if actual != expected_entitlements:
        raise RuntimeError(
            f"Worker entitlement mismatch: got {sorted(actual)}, "
            f"expected {sorted(expected_entitlements)}."
        )


def build_worker(out_bundle: Path = DEFAULT_OUT, entitlements: dict | None = None) -> Path:
    if sys.platform != "darwin":
        raise RuntimeError("Building KittyAIWorker.app requires macOS with Xcode Command Line Tools.")

    source = HERE / "worker.c"
    if not source.is_file():
        raise FileNotFoundError(f"Missing worker source: {source}")

    ent_dict = ENTITLEMENTS if entitlements is None else entitlements
    out_bundle = Path(out_bundle).resolve()
    out_bundle.parent.mkdir(parents=True, exist_ok=True)
    if out_bundle.exists():
        shutil.rmtree(out_bundle)

    exe = out_bundle / "Contents" / "MacOS" / "KittyAIWorker"
    exe.parent.mkdir(parents=True, exist_ok=True)

    run([
        "/usr/bin/xcrun", "clang",
        "-Wall", "-Wextra", "-Werror", "-O2",
        source, "-o", exe,
    ])
    os.chmod(exe, 0o755)

    (out_bundle / "Contents" / "Info.plist").write_bytes(plistlib.dumps({
        "CFBundleIdentifier": BUNDLE_ID,
        "CFBundleName": "KittyAIWorker",
        "CFBundleExecutable": exe.name,
        "CFBundlePackageType": "APPL",
        "CFBundleVersion": "1",
        "CFBundleShortVersionString": "0.1.0",
        "LSBackgroundOnly": True,
    }))

    ent_path = out_bundle.parent / "entitlements.plist"
    ent_path.write_bytes(plistlib.dumps(ent_dict))
    try:
        run([
            "/usr/bin/codesign", "--force", "--sign", "-",
            "--entitlements", ent_path, out_bundle,
        ])
    finally:
        try:
            ent_path.unlink()
        except OSError:
            pass

    verify_signature(out_bundle, expected_entitlements=ent_dict)
    return out_bundle


def main():
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_OUT
    try:
        bundle = build_worker(target)
    except Exception as exc:
        print(f"BUILD FAILED: {exc}", file=sys.stderr)
        return 1
    print(f"Built & verified sandboxed worker: {bundle}")
    print("Entitlements: com.apple.security.app-sandbox = true (zero network / zero home access)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
