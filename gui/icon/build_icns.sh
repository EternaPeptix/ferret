#!/bin/bash
# build_icns.sh — pack gui/icon/icon-1024.png as gui/Resources/AppIcon.icns (macOS: sips, iconutil).
#
#   gui/icon/build_icns.sh            writes ../Resources/AppIcon.icns next to this script's folder
#
# Only needed when icon-1024.png changes; AppIcon.icns is tracked, so a normal build does not run this.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$HERE/../Resources/AppIcon.icns"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

SRC="$HERE/icon-1024.png"
if [ ! -f "$SRC" ]; then
    echo "build_icns.sh: missing $SRC (refusing to fall back to legacy make_icon.py weave)" >&2
    exit 1
fi
SET="$WORK/AppIcon.iconset"
mkdir -p "$SET"
for s in 16 32 128 256 512; do
    sips -z "$s" "$s" "$SRC" --out "$SET/icon_${s}x${s}.png" >/dev/null
    d=$((s * 2))
    sips -z "$d" "$d" "$SRC" --out "$SET/icon_${s}x${s}@2x.png" >/dev/null
done
mkdir -p "$(dirname "$OUT")"
iconutil -c icns "$SET" -o "$OUT"
echo "wrote $OUT ($(du -h "$OUT" | cut -f1))"
