"""Compile and ad-hoc sign KittyAIWorker.app with minimal App Sandbox entitlements.

Produces:
    worker/build/KittyAIWorker.app

Entitlements:
    {"com.apple.security.app-sandbox": True}  (nothing else — no network, no file access)
"""
from pathlib import Path
import hashlib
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
LLAMA_CPP_REVISION = "fd36a77cf9f29abaabf0ab43dbd0667110077e15"
MODEL_FILENAME = "Qwen3-1.7B-Q4_K_M.gguf"
MODEL_SHA256 = "d2387ca2dbfee2ffabce7120d3770dadca0b293052bc2f0e138fdc940d9bc7b5"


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


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _build_llama_worker(out_bundle, model_path, llama_source, cmake):
    if not model_path or not llama_source or not cmake:
        raise ValueError("LLM worker builds require local model, pinned llama.cpp source, and CMake paths")
    model_path = Path(model_path).resolve()
    llama_source = Path(llama_source).resolve()
    cmake = Path(cmake).resolve()
    if not model_path.is_file() or model_path.name != MODEL_FILENAME:
        raise ValueError(f"Expected a local {MODEL_FILENAME} model file")
    if sha256_file(model_path) != MODEL_SHA256:
        raise ValueError("Local GGUF checksum does not match the approved Qwen3-1.7B artifact")
    revision = subprocess.run(
        ["/usr/bin/git", "-C", str(llama_source), "rev-parse", "HEAD"],
        check=True, capture_output=True, text=True, timeout=10,
    ).stdout.strip()
    if revision != LLAMA_CPP_REVISION:
        raise ValueError("Local llama.cpp source revision does not match the approved b13735 pin")
    if not cmake.is_file():
        raise FileNotFoundError(f"Missing CMake executable: {cmake}")
    build_dir = out_bundle.parent / "llama-cpu-build"
    run([
        cmake, "-S", HERE, "-B", build_dir,
        f"-DLLAMA_CPP_SOURCE={llama_source}",
        "-DCMAKE_BUILD_TYPE=Release",
        "-DCMAKE_OSX_ARCHITECTURES=arm64",
    ], timeout=120)
    run([cmake, "--build", build_dir, "--target", "KittyAIWorker", "-j", "4"], timeout=1800)
    built_executable = build_dir / "bin" / "KittyAIWorker"
    if not built_executable.is_file():
        raise FileNotFoundError("CMake did not produce the native LLM worker")
    exe = out_bundle / "Contents" / "MacOS" / "KittyAIWorker"
    exe.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(built_executable, exe)
    resources = out_bundle / "Contents" / "Resources"
    resources.mkdir(parents=True, exist_ok=True)
    shutil.copy2(model_path, resources / MODEL_FILENAME)


def build_worker(
    out_bundle: Path = DEFAULT_OUT,
    entitlements: dict | None = None,
    *,
    model_path: Path | None = None,
    llama_source: Path | None = None,
    cmake: Path | None = None,
) -> Path:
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

    if model_path is None:
        run([
            "/usr/bin/xcrun", "clang",
            "-Wall", "-Wextra", "-Werror", "-O2",
            source, "-o", exe,
        ])
    else:
        _build_llama_worker(out_bundle, model_path, llama_source, cmake)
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
    model_path = os.environ.get("CURSORKITTY_QWEN3_1_7B_MODEL")
    llama_source = os.environ.get("CURSORKITTY_LLAMA_CPP_SOURCE")
    cmake = os.environ.get("CURSORKITTY_CMAKE") or shutil.which("cmake")
    try:
        bundle = build_worker(
            target,
            model_path=Path(model_path) if model_path else None,
            llama_source=Path(llama_source) if llama_source else None,
            cmake=Path(cmake) if cmake else None,
        )
    except Exception as exc:
        print(f"BUILD FAILED: {exc}", file=sys.stderr)
        return 1
    print(f"Built & verified sandboxed worker: {bundle}")
    print("Entitlements: com.apple.security.app-sandbox = true (no network or user file entitlements)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
