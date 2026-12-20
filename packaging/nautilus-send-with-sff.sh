#!/usr/bin/env bash
# Nautilus script: right-click -> Scripts -> Send with SFF
# Installed to ~/.local/share/nautilus/scripts/Send with SFF
set -euo pipefail

if [ -z "${NAUTILUS_SCRIPT_SELECTED_FILE_PATHS:-}" ]; then
  exit 0
fi

mapfile -t FILES <<< "$NAUTILUS_SCRIPT_SELECTED_FILE_PATHS"
if command -v sff-gui >/dev/null 2>&1; then
  exec sff-gui "${FILES[@]}"
elif [ -x "$HOME/.local/bin/sff-gui" ]; then
  exec "$HOME/.local/bin/sff-gui" "${FILES[@]}"
elif command -v notify-send >/dev/null 2>&1; then
  notify-send "SFF" "sff-gui not found on PATH. Install it or run sff send from a terminal."
fi
