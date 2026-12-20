#!/usr/bin/env bash
# Nautilus script: right-click -> Scripts -> Send with SFF
# Installed to ~/.local/share/nautilus/scripts/Send with SFF
set -euo pipefail

SFF_GUI_HINT=""

if [[ -z "${NAUTILUS_SCRIPT_SELECTED_FILE_PATHS:-}" ]]; then
  exit 0
fi

# NAUTILUS_SCRIPT_SELECTED_FILE_PATHS is newline-terminated; use printf '%s' so
# mapfile never appends a trailing empty "" element.
mapfile -t RAW_FILES < <(printf '%s' "${NAUTILUS_SCRIPT_SELECTED_FILE_PATHS}")
FILES=()
for f in "${RAW_FILES[@]}"; do
  [[ -n "${f}" ]] && FILES+=("${f}")
done
if [[ ${#FILES[@]} -eq 0 ]]; then
  exit 0
fi

if [[ -n "${SFF_GUI_HINT}" && -x "${SFF_GUI_HINT}" ]]; then
  exec "${SFF_GUI_HINT}" "${FILES[@]}"
elif command -v sff-gui >/dev/null 2>&1; then
  exec sff-gui "${FILES[@]}"
elif [[ -x "${HOME}/.local/bin/sff-gui" ]]; then
  exec "${HOME}/.local/bin/sff-gui" "${FILES[@]}"
elif [[ -x "/usr/bin/sff-gui" ]]; then
  exec /usr/bin/sff-gui "${FILES[@]}"
elif command -v notify-send >/dev/null 2>&1; then
  notify-send "SFF" "sff-gui not found. Re-run 'sff install-desktop' or send from a terminal with 'sff send'."
fi
