#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
#
# Make the installer and the portable archive of the build in dist/, into packed/.
#     packaging/pack.sh windows-x64|macos-arm64|macos-x64|linux-x64 VERSION
set -euo pipefail
name=$1 version=$2
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/.."
rm -rf packed && mkdir packed

windows() {
  (cd dist && 7z a -tzip -bso0 "../packed/prohori-portable-$name.zip" Prohori)
  local compiler="/c/Program Files (x86)/Inno Setup 6/ISCC.exe"
  MSYS_NO_PATHCONV=1 "$compiler" /Q "/DVersion=$version" 'packaging\windows.iss'
}

macos() {
  local stage
  stage=$(mktemp -d)
  cp -R dist/Prohori.app "$stage/"
  ln -s /Applications "$stage/Applications"
  # Now and then the system still looks at the new files and refuses; then once more.
  local try
  for try in 1 2 3 4 5; do
    hdiutil create -quiet -volname Prohori -srcfolder "$stage" -format UDZO -ov "packed/prohori-$name.dmg" && return
    echo "try $try failed" >&2
    sleep 5
  done
  return 1
}

# The tool and the start program of an AppImage, by their hashes: https://github.com/AppImage
fetch() {
  curl --fail --silent --show-error --location --proto '=https' --output "$2" "$1"
  echo "$3  $2" | sha256sum --check --quiet
}

linux() {
  tar -C dist -czf "packed/prohori-portable-$name.tar.gz" Prohori
  local work
  work=$(mktemp -d)
  fetch https://github.com/AppImage/appimagetool/releases/download/1.9.1/appimagetool-x86_64.AppImage \
    "$work/tool" ed4ce84f0d9caff66f50bcca6ff6f35aae54ce8135408b3fa33abfc3cb384eb0
  fetch https://github.com/AppImage/type2-runtime/releases/download/20251108/runtime-x86_64 \
    "$work/runtime" 2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d
  local image="$work/Prohori.AppDir"
  cp -R dist/Prohori "$image"
  cp packaging/icons/prohori.png packaging/prohori.desktop "$image/"
  # Without a word it is the app; with words it is the command line.
  cat >"$image/AppRun" <<'RUN'
#!/bin/sh
here=$(dirname "$(readlink -f "$0")")
if [ $# -eq 0 ]; then exec "$here/prohori-desktop"; fi
if [ "$1" = --app ]; then shift; exec "$here/prohori-desktop" "$@"; fi
exec "$here/prohori" "$@"
RUN
  chmod +x "$image/AppRun" "$work/tool"
  # The tool is an AppImage itself; unpacking it needs no FUSE.
  ARCH=x86_64 APPIMAGE_EXTRACT_AND_RUN=1 "$work/tool" --runtime-file "$work/runtime" \
    "$image" "packed/prohori-$name.AppImage"
}

case $name in
  windows-*) windows ;;
  macos-*) macos ;;
  linux-*) linux ;;
  *) echo "unknown system $name" >&2 && exit 2 ;;
esac
(cd packed && if command -v sha256sum >/dev/null; then sha256sum -- *; else shasum -a 256 -- *; fi)
