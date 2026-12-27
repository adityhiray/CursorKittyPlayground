# CursorKitty Playground
Native macOS desktop companion using Python + PyObjC, with original pre-rendered white kitten sprites. Separate from CursorKitty and CursorKittyAI. No Swift compilation required and no ML/cloud account.

## Run on your Mac
Extract this folder under ~/Documents/TUD. In VS Code Terminal:
```bash
cd ~/Documents/TUD/CursorKittyPlayground
conda activate cursorkitty
python -m pip install -r requirements.txt
python -m unittest discover -s tests
./run.command
```
Look for the paw icon in the menu bar. Choose Play & explore, Chase cursor, Rest here, Hide kitten, Reset onto nearest platform, or Quit. The assistant menu also offers Talk to Kitty, a filename-only organization preview, and an explicit offline worker isolation check. Quit via the menu before restarting. The application opens a click-through transparent native panel. The terminal runs the process until the application quits.

## What this version does
- Treats visible, sufficiently wide top edges of ordinary layer-0 application windows as one-way platforms.
- Clips hidden sections against overlapping front windows and includes the primary display's usable bottom edge as a floor.
- Perches on a window at startup, walks, picks autonomous destinations, accelerates and jumps to reachable platforms; descends under gravity and lands on the first platform under its feet.
- Chases nearby cursor in Play mode or actively seeks cursor-adjacent surfaces in Chase mode. Does not fly to the cursor.
- Drops if a supporting platform disappears and can be reset from its menu.
- Uses cached images, polls window metadata four times per second while visible; no screen capture, no screen pixels saved, no telemetry.
- Offers a user-initiated probe of the signed synthetic worker's App Sandbox; the worker exits after 120 seconds idle and is closed when the app quits.
- The worker check does not load an LLM or process documents. The main CursorKitty app is not independently network-sandboxed.

## Source layout
- kitty/physics.py: deterministic movement logic and platform clipping, portable unit tests.
- kitty/app.py: PyObjC/AppKit UI, Quartz window metadata and pointer queries.
- assets/sprites: original white kitten art.
- notebooks/01_platform_playground.ipynb: optional local simulation for development.

## Limitations
Primary display only in this first version. Application outer top edges only, not lines inside documents. No true 3D rig, physical body collider or mouse pounce interaction. Jumps use a simplified ballistic arc, limited by reachability. If no suitable ledges are reachable the cat walks on its current surface; Reset lets you move it to the nearest other platform. Sitting, jumping and sleeping are static rendered poses; only walking/running have a frame sequence. This is native Python source, not a signed standalone app bundle. Physics unit tests and Python syntax checked on Linux; the PyObjC GUI must be tested on a real Mac.
