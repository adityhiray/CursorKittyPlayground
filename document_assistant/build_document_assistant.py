"""Build and ad-hoc sign CursorKittyDocumentAssistant.app with its private embedded XPC service."""
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path(__file__).resolve().parent
WORKER = ROOT / "worker" / "build" / "KittyAIWorker.app"
OUT = SOURCE / "build" / "CursorKittyDocumentAssistant.app"
XPC_NAME = "KittyAIWorkerXPC.xpc"
XPC_BUNDLE_ID = "local.cursorkitty.documentassistant.workerxpc"
APP_BUNDLE_ID = "local.cursorkitty.documentassistant"

APP_ENTITLEMENTS = {
    "com.apple.security.app-sandbox": True,
    "com.apple.security.files.user-selected.read-only": True,
}
XPC_ENTITLEMENTS = {
    "com.apple.security.app-sandbox": True,
}
NESTED_WORKER_ENTITLEMENTS = {
    "com.apple.security.app-sandbox": True,
    "com.apple.security.inherit": True,
}


def run(args, timeout=120):
    return subprocess.run([str(x) for x in args], check=True, capture_output=True, timeout=timeout)


def verify_entitlements(bundle: Path, expected: dict):
    run(["/usr/bin/codesign", "--verify", "--strict", "--deep", bundle])
    info = run(["/usr/bin/codesign", "-d", "--entitlements", "-", "--xml", bundle])
    raw = info.stdout + info.stderr
    match = re.search(rb"<\?xml.*?</plist>", raw, re.S)
    if not match or plistlib.loads(match.group()) != expected:
        raise RuntimeError(
            f"{bundle.name} entitlements mismatch: expected {sorted(expected)}"
        )


def verify(bundle: Path):
    xpc_bundle = bundle / "Contents" / "XPCServices" / XPC_NAME
    worker_bundle = xpc_bundle / "Contents" / "Resources" / "KittyAIWorker.app"
    verify_entitlements(worker_bundle, NESTED_WORKER_ENTITLEMENTS)
    verify_entitlements(xpc_bundle, XPC_ENTITLEMENTS)
    verify_entitlements(bundle, APP_ENTITLEMENTS)


def build():
    if sys.platform != "darwin":
        raise RuntimeError("The document assistant must be built and signed on macOS.")
    if not WORKER.is_dir():
        raise FileNotFoundError("The existing signed Qwen3 CPU worker is missing; no model is downloaded.")
    verify_entitlements(WORKER, XPC_ENTITLEMENTS)

    if OUT.exists():
        shutil.rmtree(OUT)

    clang = subprocess.run(
        ["/usr/bin/xcrun", "--find", "clang"], check=True, capture_output=True, text=True, timeout=15
    ).stdout.strip()
    sdk = subprocess.run(
        ["/usr/bin/xcrun", "--sdk", "macosx", "--show-sdk-path"], check=True, capture_output=True, text=True, timeout=15
    ).stdout.strip()

    # 1. Build embedded private XPC service (App Sandbox only, zero file/network entitlements).
    xpc_bundle = OUT / "Contents" / "XPCServices" / XPC_NAME
    xpc_macos = xpc_bundle / "Contents" / "MacOS"
    xpc_resources = xpc_bundle / "Contents" / "Resources"
    xpc_macos.mkdir(parents=True)
    xpc_resources.mkdir(parents=True)

    run([
        clang, "-isysroot", sdk, "-fobjc-arc", "-O2", "-Wall", "-Wextra", "-Werror",
        "-I", SOURCE,
        "-framework", "Foundation",
        SOURCE / "xpc_service.m",
        "-o", xpc_macos / "KittyAIWorkerXPC",
    ])
    shutil.copytree(WORKER, xpc_resources / "KittyAIWorker.app", symlinks=True)
    (xpc_bundle / "Contents" / "Info.plist").write_bytes(plistlib.dumps({
        "CFBundleIdentifier": XPC_BUNDLE_ID,
        "CFBundleName": "KittyAIWorkerXPC",
        "CFBundleExecutable": "KittyAIWorkerXPC",
        "CFBundlePackageType": "XPC!",
        "CFBundleVersion": "9",
        "CFBundleShortVersionString": "0.9.0",
        "XPCService": {
            "ServiceType": "Application",
            "JoinExistingSession": False,
        },
    }))

    # 2. Build host sandboxed document assistant app.
    app_macos = OUT / "Contents" / "MacOS"
    app_resources = OUT / "Contents" / "Resources"
    app_macos.mkdir(parents=True)
    app_resources.mkdir(parents=True)

    run([
        clang, "-isysroot", sdk, "-fobjc-arc", "-O2", "-Wall", "-Wextra", "-Werror",
        "-I", SOURCE,
        "-framework", "AppKit",
        "-framework", "Foundation",
        "-framework", "PDFKit",
        "-framework", "UniformTypeIdentifiers",
        "-lz",
        SOURCE / "main.m",
        SOURCE / "hybrid_classifier.m",
        SOURCE / "doc_extractor.m",
        SOURCE / "folder_mapping.m",
        SOURCE / "adversarial_guard.m",
        SOURCE / "file_ops.m",
        SOURCE / "user_rules.m",
        SOURCE / "rules_ui.m",
        SOURCE / "batch_ui.m",
        SOURCE / "preview_ui.m",
        "-o", app_macos / "CursorKittyDocumentAssistant",
    ])
    shutil.copytree(SOURCE / "SyntheticDocuments", app_resources / "SyntheticDocuments")
    if (SOURCE / "SyntheticTestDir").is_dir():
        shutil.copytree(SOURCE / "SyntheticTestDir", app_resources / "SyntheticTestDir")
    if (SOURCE / "SyntheticAdversarial").is_dir():
        shutil.copytree(SOURCE / "SyntheticAdversarial", app_resources / "SyntheticAdversarial")

    # Generate signed SHA-256 fixture manifest for trusted synthetic provenance.
    import hashlib
    manifest = {}
    for folder_name in ("SyntheticDocuments", "SyntheticTestDir", "SyntheticAdversarial"):
        folder = app_resources / folder_name
        if folder.is_dir():
            for f in sorted(folder.iterdir()):
                if f.is_file() and not f.name.startswith("."):
                    manifest[f"{folder_name}/{f.name}"] = hashlib.sha256(f.read_bytes()).hexdigest()
    (app_resources / "fixture-manifest.plist").write_bytes(plistlib.dumps(manifest))

    (OUT / "Contents" / "Info.plist").write_bytes(plistlib.dumps({
        "CFBundleIdentifier": APP_BUNDLE_ID,
        "CFBundleName": "CursorKittyDocumentAssistant",
        "CFBundleExecutable": "CursorKittyDocumentAssistant",
        "CFBundlePackageType": "APPL",
        "CFBundleVersion": "9",
        "CFBundleShortVersionString": "0.9.0",
        "LSApplicationCategoryType": "public.app-category.utilities",
        "NSHighResolutionCapable": True,
    }))

    # 3. Sign inner-to-outer with exact minimal entitlements.
    # The nested KittyAIWorker.app inherits KittyAIWorkerXPC.xpc's minimal
    # app-sandbox-only container (Apple-required for sandboxed child spawn).
    nested_worker = xpc_resources / "KittyAIWorker.app"
    worker_ent_path = SOURCE / "build" / "nested-worker-entitlements.plist"
    xpc_ent_path = SOURCE / "build" / "xpc-entitlements.plist"
    app_ent_path = SOURCE / "build" / "document-assistant-entitlements.plist"
    worker_ent_path.write_bytes(plistlib.dumps(NESTED_WORKER_ENTITLEMENTS))
    xpc_ent_path.write_bytes(plistlib.dumps(XPC_ENTITLEMENTS))
    app_ent_path.write_bytes(plistlib.dumps(APP_ENTITLEMENTS))
    try:
        run(["/usr/bin/codesign", "--force", "--sign", "-", "--entitlements", worker_ent_path, nested_worker])
        run(["/usr/bin/codesign", "--force", "--sign", "-", "--entitlements", xpc_ent_path, xpc_bundle])
        run(["/usr/bin/codesign", "--force", "--sign", "-", "--entitlements", app_ent_path, OUT])
    finally:
        worker_ent_path.unlink(missing_ok=True)
        xpc_ent_path.unlink(missing_ok=True)
        app_ent_path.unlink(missing_ok=True)

    verify(OUT)
    return OUT


if __name__ == "__main__":
    print(build())
