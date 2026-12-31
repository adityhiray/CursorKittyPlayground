# CursorKitty Playground (v0.11)

Native macOS desktop companion and separate sandboxed file-organization tools built with Python/PyObjC and Clang/AppKit (Apple Silicon / macOS). No Swift compilation required, no cloud AI, and no network access inside the sandboxed assistant or organizer.

## Run the Desktop Companion
```bash
cd ~/Documents/TUD/CursorKittyPlayground
conda activate cursorkitty
python -m pip install -r requirements.txt
python -m unittest discover -s tests
./run.command
```
Use the paw icon in the menu bar to choose Play & explore, Chase cursor, Rest here, Hide kitten, Reset onto nearest platform, Talk to Kitty, Organize Files…, or Quit. The panel is click-through and polls window metadata four times per second while visible with no screen capture or telemetry by default.

## Desktop Companion Integration & Adaptive Local Chat (v0.11)
- **File Organizer Launch (`Organize Files…`)**: Launches the separate ad-hoc signed, App-Sandboxed `CursorKittyFileOrganizer.app` via native macOS APIs, reusing any running instance. No document contents, directory listings, or security-scoped bookmarks are passed between the companion and the organizer.
- **Restored `Talk to Kitty…` Chat**: Opens directly from the menu bar with standard macOS responder-chain shortcuts (`Cmd+C`, `Cmd+V`, `Cmd+X`, `Cmd+A`, `Cmd+Z`, `Cmd+Shift+Z`), plain-text paste, `Enter` to send, `Shift+Enter` for newline, and status labels (`AI disabled`, `Loading model`, `AI ready`, `Reduced-resource mode`, `Generating response`, `Waiting for resources`, `Model unloaded`, `Insufficient memory`).
- **Adaptive Physical-Footprint Inference (CPU-Only Qwen3 1.7B Q4_K_M)**:
  - Measured profiles (`Compact-1T-512`, `Eco-1T-1024`, `Balanced-2T-2048`, `Extended-2T-4096`) enforce separate physical-footprint and mmap-inclusive RSS ceilings while preserving the full **1.5 GiB** system memory reserve and treating configured RAM/CPU caps as hard maximums.
  - Uses Qwen3 non-thinking mode (`/no_think`) and strips closed or unfinished `<think>` blocks before display.
  - Protects active profile/budget ownership from stale unload callbacks during worker replacement, preserves `_resource_blocked` until explicit recovery, and avoids re-entrant deadlock on `IsolationError` security lockout.
  - **Cross-Process Mutual Exclusion**: `NativeMacResourceSampler` and `CursorKittyDocumentAssistant` share the advisory `model-load.lock` file inside the Document Assistant sandbox container so chat and document analysis cannot load models simultaneously.
- **Known Live-Test Precondition**: The 6 legacy `AIActualControllerLLMTests` use a fixed `3.0 GiB` budget (`4.50 GiB` required with the `1.5 GiB` reserve) and legitimately refuse admission when available memory is below `4.50 GiB`.

## Controlled File Organizer (`CursorKittyFileOrganizer.app`, v0.10)
A separate, ad-hoc signed, App-Sandboxed utility with **only** these entitlements:
- `com.apple.security.app-sandbox = true`
- `com.apple.security.files.bookmarks.app-scope = true`
- `com.apple.security.files.user-selected.read-write = true`

It has **zero network entitlements**, **zero LLM integration**, **zero XPC services**, and **zero shell execution**.

### Build and Run
```bash
conda activate cursorkitty
python file_organizer/build_file_organizer.py
open file_organizer/build/CursorKittyFileOrganizer.app
```

### Features
- **Unified Selection (`Choose Files or Folder…`)**: Single native `NSOpenPanel` supporting a single file, multiple individual files, or a single folder. Mixed file+folder and multi-folder selections are rejected explicitly.
- **Scoped Rescanning (`Rescan Selection`)**: Preserves the original selection scope (individual selected files stay scoped to those files; authorizing a workspace for Apply never widens rescan into folder scanning).
- **Document Types (`TXT`, `CSV`, `JSON`)**: All three are treated identically as ordinary untrusted documents. JSON is never parsed or executed as file-operation instructions; JSON proposal import has been removed.
- **Rules-Based Classification**: Reuses `document_assistant/hybrid_classifier.m` deterministically in memory (no LLM, no intermediate JSON files).
- **Separated Statuses**:
  - `Ready`: Safely validated with a deterministic category and destination.
  - `Needs review` (orange): Safely validated file with uncertain classification; remains editable for manual override and explicit review.
  - `Blocked` (red): Genuine security, filesystem, extension, encoding, symlink/hardlink, size, or outside-workspace failure; editing and approvals are disabled.
  - Operation statuses: `completed` (green), `skipped` (secondary), `failed` (red), `Undone` (blue).
- **Manual Overrides**: Edit the suggested filename and approved destination folder for any non-blocked file (including `Needs review`). Manual inputs pass the exact same validation checks (safe filename, preserved extension, approved category folder, workspace containment when authorized) and clear affected approvals on change.
- **Independent Move & Rename Approvals**: `Move` and `Rename` checkboxes are independently selectable for all four combinations. No-op approvals (unchanged filename or same-directory destination) are disabled. Explicitly approved, safely validated rename-only operations are permitted on `Needs review` files.
- **Execution, History & Undo**:
  - Explicit confirmation dialog before applying approved operations.
  - Atomic, same-volume, no-overwrite moves/renames via descriptor-relative `renameatx_np(..., RENAME_EXCL)` with inode, size, and SHA-256 verification.
  - Local operation journal recording source, destination, identity, checksum, status, and timestamp.
  - **History…**, **Undo Last Op…**, and **Undo Last Batch…** (per-file undo with confirmation). Undo updates tracked selection URLs directly from validated journal paths across rescans.
- **Native macOS Menus & Shortcuts**: Standard AppKit App, File, and Edit menus (`Cmd+Q`, `Cmd+W`, `Cmd+Z`, `Cmd+Shift+Z`, `Cmd+X`, `Cmd+C`, `Cmd+V`, `Cmd+A`) using the normal responder chain. Text-editing Undo/Redo are strictly separate from filesystem Undo. No clipboard monitoring or global keyboard hooks.

## Pilot Restrictions & Current Limitations
- **Disposable Workspace Required for Writes**: Applying or undoing filesystem operations requires an explicitly authorized local, non-symlink, non-cloud directory containing a single-link regular file named `.cursorkitty-disposable-workspace`. This marker designates workspace intent only and does not prove document contents are synthetic. Real personal-document processing remains disabled.
- **Deferred Workspace Authorization**: Individual files are analyzed immediately using only their explicit file-selection permissions. When Apply requires directory write authorization, the native folder picker opens directly (no redundant custom alert), pre-positioned at the suggested containing folder when possible. Valid session workspaces covering all approved files are reused without re-prompting.
- **Scan Limits**:
  - Maximum **64 items** per discovery or selection scan (partial scans are explicitly disclosed).
  - Maximum **64 KiB** per document file (regular single-link files only; symlinks, hardlinks, empty, binary/null-byte, invalid UTF-8, and oversized files are rejected).
  - Folder discovery scans **only** direct entries of the workspace root and its optional same-volume, non-symlink `Inbox/` directory using descriptor-relative enumeration (`fdopendir` / `readdir`).
- **Residual Caveats**:
  - Descriptor-relative operations reduce race windows but do not eliminate all possible concurrent filesystem TOCTOU conditions.
  - **Undo Last Batch…** restores files one at a time (not whole-batch atomic); partial failures are reported explicitly.
  - `CursorKittyFileOrganizer.app` is rules-only; it does not invoke the local LLM.
  - The main Python desktop companion (`kitty/`) is not independently network-sandboxed.
- **Document Assistant (`document_assistant/`)**: Separate read-only sandboxed app (`user-selected.read-only`) with embedded sandboxed `KittyAIWorkerXPC.xpc` (no network/file entitlements) running local Qwen3 1.7B Q4_K_M CPU-only with a 1.5 GiB system memory reserve. Live LLM tests require sufficient free memory (`CURSORKITTY_TEST_LLAMA=1`).

## Persistent Directory Authorization (v0.10)
- **Explicit Opt-In Only**: Authorizing a folder during Apply is **session-only by default**. To persist access across restarts, either check *"Remember this disposable workspace across restarts (optional)"* in the native folder picker or add it explicitly via **Authorized Folders…**.
- **No Startup Scanning**: Stored bookmarks are validated on enable/use (resolution, scoped access, local/non-symlink/non-system checks, canonical path, directory `inode`/`device`/volume UUID, and `.cursorkitty-disposable-workspace` marker) without enumerating or reading any documents.
- **Management & Revocation**: **Authorized Folders…** displays stored folder statuses (`Authorized`, `Stale`, `Identity mismatch`, `Relocated`, `Missing marker`, `Unavailable`, `Invalid`) and supports adding, revoking a single entry, or revoking all entries. Revocation persists first (never reporting success if the store write fails), releases active scoped access, and clears pending approvals.
- **Duplicate/Overlap Protection**: Duplicate paths, matching directory identities, and overlapping parent/child workspace authorizations are rejected.
- **Private Bounded Store**: Saved inside the app sandbox at `authorized-workspaces.plist` (XML plist, `0600`, private `O_CREAT|O_EXCL` atomic write + `fsync`, bounded descriptor-based read, max 16 entries / 64 KiB, strict schema/identity/duplicate/overlap validation on both load and save, fail-closed on corruption with no silent overwrite). Stale concurrent instances reload disk state before mutating so revoked entries cannot be resurrected. Diagnostic CLI bookmark helpers refuse to operate on the production store.
- **Unsaved Edit Protection**: Editing a filename or destination disables Apply, blocks row switching and checkbox toggles until `Update Selection` (or Enter in Filename) is applied, and retains the selected row afterward. Pressing Enter never triggers Apply.
- **Ad-Hoc Rebuild Caveat**: Cross-process persistence and revocation succeeded for the disposable workspace inside the app container (and remained resolvable after an ad-hoc rebuild in that test), but external user-selected folder bookmarks on macOS may become invalid when an ad-hoc rebuild changes the binary signature hash; if that occurs, the entry is marked invalid/stale and requires explicit re-authorization. A stable signing identity (e.g. Apple Development certificate) is recommended for long-term persistence across rebuilds.

## Verification
```bash
# Python regression suite (set CURSORKITTY_TEST_LLAMA=1 when memory permits)
CURSORKITTY_TEST_LLAMA=0 python -m unittest discover -s tests -v

# Native File Organizer regression & isolation
file_organizer/build/CursorKittyFileOrganizer.app/Contents/MacOS/CursorKittyFileOrganizer --test-file-organizer
file_organizer/build/CursorKittyFileOrganizer.app/Contents/MacOS/CursorKittyFileOrganizer --verify-isolation /path/to/outside_probe.txt

# Native Document Assistant regression & isolation
document_assistant/build/CursorKittyDocumentAssistant.app/Contents/MacOS/CursorKittyDocumentAssistant --test-file-ops
document_assistant/build/CursorKittyDocumentAssistant.app/Contents/MacOS/CursorKittyDocumentAssistant --test-v06-hardening
document_assistant/build/CursorKittyDocumentAssistant.app/Contents/MacOS/CursorKittyDocumentAssistant --test-adversarial
document_assistant/build/CursorKittyDocumentAssistant.app/Contents/MacOS/CursorKittyDocumentAssistant --verify-isolation
```

## Source Layout
- `kitty/physics.py`: deterministic movement logic and platform clipping (independent of PyObjC).
- `kitty/app.py`: PyObjC/AppKit UI, Quartz window metadata, and pointer queries.
- `file_organizer/`: standalone sandboxed `CursorKittyFileOrganizer.app` (v0.9).
- `document_assistant/`: standalone read-only sandboxed `CursorKittyDocumentAssistant.app`, shared `file_ops.m`, `folder_mapping.m`, `hybrid_classifier.m`, and embedded XPC worker.
- `assets/sprites`: original white kitten artwork.
- `docs/CursorKittyGuide.pdf`: historical pre-v0.9 build manual (see release notes for discrepancies with v0.9).
- `tests/`: Python unit tests.
