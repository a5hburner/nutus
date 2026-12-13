#!/bin/sh
# Builds Nutus for Mac as a drag-to-install disk image (DMG) and writes the update feed.
#
#   scripts/release-mac.sh                      unsigned build, for testing on this Mac
#   DEVELOPER_ID="Developer ID Application: Your Name (TEAMID)" \
#   TEAM_ID=TEAMID NOTARY_PROFILE=nutus-notary \
#   RELEASE_BASE_URL=https://downloads.example.com/nutus \
#   scripts/release-mac.sh                      signed, notarized, ready to publish
#
# NOTARY_PROFILE is created once with:
#   xcrun notarytool store-credentials nutus-notary --apple-id YOU --team-id TEAMID
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${OUT_DIR:-$ROOT/dist}"
WORK="$(mktemp -d -t nutus-release)"
cleanup() { [ -n "$WORK" ] && [ -d "$WORK" ] && rm -rf -- "$WORK"; }
trap cleanup EXIT
mkdir -p "$OUT"

VERSION="$(sed -n 's/.*MARKETING_VERSION = \([0-9.]*\);.*/\1/p' "$ROOT/apple/Nutus.xcodeproj/project.pbxproj" | head -1)"
echo "Building Nutus $VERSION"

FEED=""
[ -n "${RELEASE_BASE_URL:-}" ] && FEED="$RELEASE_BASE_URL/latest.json"

if [ -n "${DEVELOPER_ID:-}" ]; then
  xcodebuild -project "$ROOT/apple/Nutus.xcodeproj" -scheme NutusMac -configuration Release \
    -derivedDataPath "$WORK/dd" NUTUS_UPDATE_FEED_URL="$FEED" \
    CODE_SIGN_STYLE=Manual CODE_SIGN_IDENTITY="$DEVELOPER_ID" DEVELOPMENT_TEAM="${TEAM_ID:?set TEAM_ID}" \
    ENABLE_HARDENED_RUNTIME=YES OTHER_CODE_SIGN_FLAGS=--timestamp build > "$WORK/build.log" 2>&1 || { tail -30 "$WORK/build.log"; exit 1; }
else
  xcodebuild -project "$ROOT/apple/Nutus.xcodeproj" -scheme NutusMac -configuration Release \
    -derivedDataPath "$WORK/dd" NUTUS_UPDATE_FEED_URL="$FEED" \
    CODE_SIGN_IDENTITY=- ENABLE_HARDENED_RUNTIME=NO build > "$WORK/build.log" 2>&1 || { tail -30 "$WORK/build.log"; exit 1; }
fi
grep -E "Bundled Nutus engine" "$WORK/build.log" || true

APP="$WORK/dd/Build/Products/Release/Nutus.app"
[ -d "$APP" ] || { echo "error: build produced no app" >&2; exit 1; }
[ -n "${DEVELOPER_ID:-}" ] && codesign --verify --deep --strict --verbose=2 "$APP"

# Disk image with the app and a shortcut to Applications.
mkdir -p "$WORK/dmg"
cp -R "$APP" "$WORK/dmg/"
ln -s /Applications "$WORK/dmg/Applications"
DMG="$OUT/Nutus-$VERSION.dmg"
hdiutil create -volname "Nutus $VERSION" -srcfolder "$WORK/dmg" -ov -format UDZO "$DMG" > /dev/null

if [ -n "${DEVELOPER_ID:-}" ]; then
  codesign --sign "$DEVELOPER_ID" --timestamp "$DMG"
  xcrun notarytool submit "$DMG" --keychain-profile "${NOTARY_PROFILE:?set NOTARY_PROFILE}" --wait
  xcrun stapler staple "$DMG"
  spctl --assess --type open --context context:primary-signature --verbose "$DMG"
else
  echo "Unsigned build: other Macs will refuse to open it. Set DEVELOPER_ID to sign and notarize."
fi

# Update feed the app checks (upload next to the DMG as latest.json).
SHA="$(shasum -a 256 "$DMG" | cut -d' ' -f1)"
cat > "$OUT/latest.json" <<JSON
{
  "version": "$VERSION",
  "url": "${RELEASE_BASE_URL:-https://downloads.example.com/nutus}/Nutus-$VERSION.dmg",
  "sha256": "$SHA",
  "notes": "Nutus $VERSION"
}
JSON
echo "Wrote $DMG and $OUT/latest.json"
