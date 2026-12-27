#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
if [[ "$(uname -s)" != Darwin ]]; then echo "This desktop application requires macOS."; exit 1; fi
if ! python -c "import AppKit, Quartz, objc" 2>/dev/null; then
  echo "Activate your cursorkitty Conda environment and run: python -m pip install -r requirements.txt"
  exit 1
fi
exec python -m kitty.app
