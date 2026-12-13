#!/bin/sh
# Xcode build phase for the Mac app: copies Nutus's engine (TypeScript sources run
# directly by Node 22.18+) and a Node binary into Nutus.app/Contents/Resources/engine.
set -eu

ENGINE_SRC="${PROJECT_DIR}/.."
DEST="${TARGET_BUILD_DIR}/${UNLOCALIZED_RESOURCES_FOLDER_PATH}/engine"
mkdir -p "$DEST"

rsync -a --delete --exclude node_modules --exclude '.DS_Store' \
  "$ENGINE_SRC/bin" "$ENGINE_SRC/src" "$ENGINE_SRC/package.json" "$DEST/"

NODE_BIN="${NUTUS_NODE:-}"
if [ -z "$NODE_BIN" ]; then
  for candidate in "$HOME/.local/node/bin/node" /opt/homebrew/bin/node /usr/local/bin/node "$(command -v node 2>/dev/null || true)"; do
    if [ -n "$candidate" ] && [ -x "$candidate" ]; then NODE_BIN="$candidate"; break; fi
  done
fi
if [ -z "$NODE_BIN" ]; then
  echo "error: Node 22.18 or later was not found. Install it or set NUTUS_NODE to its path." >&2
  exit 1
fi

VERSION="$("$NODE_BIN" -p 'process.versions.node')"
MAJOR="${VERSION%%.*}"
MINOR="$(echo "$VERSION" | cut -d. -f2)"
if [ "$MAJOR" -lt 22 ] || { [ "$MAJOR" -eq 22 ] && [ "$MINOR" -lt 18 ]; }; then
  echo "error: Nutus needs Node 22.18 or later (found $VERSION at $NODE_BIN)." >&2
  exit 1
fi

cp -fL "$NODE_BIN" "$DEST/node"
chmod 755 "$DEST/node"

# Node.js is MIT-licensed and includes third-party code under their own licenses; its LICENSE
# file holds all of those notices, and shipping Node means shipping that notice with it.
NODE_HOME="$(cd "$(dirname "$(readlink -f "$NODE_BIN")")/.." && pwd)"
if [ -f "$NODE_HOME/LICENSE" ]; then
  cp -f "$NODE_HOME/LICENSE" "$DEST/NODE-LICENSE.txt"
else
  echo "error: Node's LICENSE file was not found next to $NODE_BIN; it must ship with the app." >&2
  exit 1
fi
# Sign the helper so macOS lets it run from inside the app. Release builds signed with a
# Developer ID use the hardened runtime, which needs Node's JIT entitlements to be notarized.
if [ "${ENABLE_HARDENED_RUNTIME:-NO}" = "YES" ] && [ -n "${EXPANDED_CODE_SIGN_IDENTITY:-}" ] && [ "${EXPANDED_CODE_SIGN_IDENTITY}" != "-" ]; then
  codesign --force --timestamp --options runtime --entitlements "${PROJECT_DIR}/Config/Node.entitlements" --sign "$EXPANDED_CODE_SIGN_IDENTITY" "$DEST/node"
else
  codesign --force --sign "${EXPANDED_CODE_SIGN_IDENTITY:--}" "$DEST/node" >/dev/null 2>&1 || codesign --force --sign - "$DEST/node"
fi
echo "Bundled Nutus engine with Node $VERSION"
