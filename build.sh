#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-Petaic-NonCommercial-GPL-3.0
#
# Copyright (C) 2026 FTmenghen <FTmenghen@vip.qq.com>
#
# This project is licensed under the Non-Commercial GPL License
# (GPL-3.0 with a non-commercial use restriction). It is provided for
# learning, research, testing and other non-commercial purposes only.
#
# You may use, copy, modify and distribute this software for
# non-commercial purposes provided that this notice is retained and
# derivative works are distributed under the same license. Any
# commercial use requires prior written permission from the copyright
# holder.
#
# This software is distributed in the hope that it will be useful, but
# WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the LICENSE
# file for details.

# Build and install the Petaic MOC-5157 driver into a libfprint source tree.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")" && pwd)
usage() { echo "usage: $0 [--libfprint DIR]"; }

if [[ -d "$ROOT/petaic-driver" ]]; then
  DRIVER_DIR="$ROOT/petaic-driver"
elif [[ -d "$ROOT/driver_linux/petaic-driver" ]]; then
  DRIVER_DIR="$ROOT/driver_linux/petaic-driver"
else
  echo "error: petaic-driver source directory not found next to $0" >&2
  exit 1
fi

LIBFPRINT="$ROOT/libfprint"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --libfprint)
      [[ $# -ge 2 ]] || { usage >&2; exit 1; }
      LIBFPRINT="$2"
      shift 2
      ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown argument: $1" >&2; usage >&2; exit 1 ;;
  esac
done

if [[ ! -d "$LIBFPRINT" ]]; then
  echo "error: libfprint source not found: $LIBFPRINT" >&2
  echo "clone it into $ROOT/libfprint or pass --libfprint DIR" >&2
  exit 1
fi
LIBFPRINT=$(cd "$LIBFPRINT" && pwd)
[[ -f "$LIBFPRINT/meson.build" ]] || {
  echo "error: $LIBFPRINT is not a libfprint source tree" >&2
  exit 1
}

for tool in meson ninja pkg-config python3; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "error: missing tool: $tool" >&2
    exit 1
  }
done
if [[ $(id -u) -ne 0 ]]; then
  command -v sudo >/dev/null 2>&1 || {
    echo "error: sudo is required to install" >&2
    exit 1
  }
fi
run_root() {
  if [[ $(id -u) -eq 0 ]]; then "$@"; else sudo "$@"; fi
}

DRIVERS_DIR=""
for cand in "$LIBFPRINT/libfprint/drivers" "$LIBFPRINT/drivers" "$LIBFPRINT/src/drivers"; do
  if [[ -d $cand ]]; then
    DRIVERS_DIR="$cand"
    break
  fi
done
[[ -n $DRIVERS_DIR ]] || {
  echo "error: no libfprint drivers directory found" >&2
  exit 1
}

DEST="$DRIVERS_DIR/petaic"
mkdir -p "$DEST"
cp "$DRIVER_DIR/petaic.h" "$DRIVER_DIR/petaic.c" "$DRIVER_DIR/petaic-fp.c" "$DEST/"

python3 - "$LIBFPRINT" "$DEST" <<'PY'
import pathlib
import sys

root = pathlib.Path(sys.argv[1]).resolve()
dest = pathlib.Path(sys.argv[2]).resolve()
driver = "petaic"


def strip_previous(text):
    """Remove a previously inserted petaic entry, if present."""
    out = []
    skipping = False
    for line in text.splitlines(keepends=True):
        if skipping:
            if line.strip() in ("),", "}"):
                skipping = False
            continue
        stripped = line.strip()
        if stripped.startswith(f"'{driver}' : files(") or stripped.startswith(f"'{driver}': files("):
            if stripped.endswith("("):
                skipping = True
            continue
        if (
            stripped == f"'{driver}': {{}},"
            or "petaic.c'" in line
            or "petaic-fp.c'" in line
            or "subdir('petaic')" in line
        ):
            continue
        out.append(line)
    return "".join(out)


def insert_before_dict_close(text, marker, entry):
    i = text.find(marker)
    if i < 0:
        return text, False
    j = text.find("{", i)
    if j < 0:
        return text, False
    depth = 0
    for k in range(j, len(text)):
        ch = text[k]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                line_start = text.rfind("\n", 0, k) + 1
                return text[:line_start] + entry + text[line_start:], True
    return text, False


lf = root / "libfprint" / "meson.build"
text = strip_previous(lf.read_text())
rel = dest.relative_to(lf.parent).as_posix()
entry = (
    f"    '{driver}' : files(\n"
    f"        '{rel}/petaic.c',\n"
    f"        '{rel}/petaic-fp.c',\n"
    f"    ),\n"
)
text, ok = insert_before_dict_close(text, "driver_sources = {", entry)
if not ok:
    raise SystemExit("error: driver_sources not found in libfprint/meson.build")
lf.write_text(text)

rt = root / "meson.build"
text = strip_previous(rt.read_text())
text, ok = insert_before_dict_close(text, "drivers_info = {", f"    '{driver}': {{}},\n")
if not ok:
    raise SystemExit("error: drivers_info not found in meson.build")
rt.write_text(text)

(dest / "meson.build").write_text(
    "petaic_sources = files('petaic.c', 'petaic-fp.c')\n"
)
PY

BUILD_DIR="$LIBFPRINT/build"
MESON_OPTIONS=(
  -Ddrivers=petaic
  -Dintrospection=false
  -Ddoc=false
  -Dgtk-examples=false
  -Dprefix=/usr
  -Dlibdir=/usr/lib64
)
if [[ -f "$BUILD_DIR/build.ninja" ]]; then
  meson setup "$BUILD_DIR" "$LIBFPRINT" --reconfigure "${MESON_OPTIONS[@]}"
else
  meson setup "$BUILD_DIR" "$LIBFPRINT" "${MESON_OPTIONS[@]}"
fi

ninja -C "$BUILD_DIR"

run_root ninja -C "$BUILD_DIR" install
run_root install -d /usr/lib/udev/rules.d
run_root install -m 0644 "$DRIVER_DIR/70-petaic.rules" /usr/lib/udev/rules.d/70-petaic.rules
run_root rm -f /usr/lib/udev/rules.d/99-petaic.rules
run_root udevadm control --reload-rules || true
run_root udevadm trigger || true
if command -v fprintd-list >/dev/null 2>&1; then
  run_root systemctl restart fprintd || true
fi

echo "==> installed; try: fprintd-list $USER"
