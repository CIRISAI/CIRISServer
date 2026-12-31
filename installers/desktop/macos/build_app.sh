#!/bin/sh
# CIRIS for macOS: wrap a staged desktop payload as CIRIS.app in a .dmg.
#
#   installers/desktop/macos/build_app.sh <staged payload dir> <version> <out dir>
#
# The payload lives in CIRIS.app/Contents/Resources/payload; the app's executable
# runs payload.json's launch_argv from there. The agent's in-place upgrade writes
# into that payload, so the app must stay where the user can write it
# (/Applications for an admin user, or ~/Applications).
#
# SIGNING: with CIRIS_MAC_IDENTITY set (a Developer ID Application identity in the
# keychain, or - for ad hoc) the app and the .dmg are signed; notarize.sh then has
# Apple check the .dmg. Without it the app is unsigned, and Gatekeeper says it is
# from an unidentified developer.
#
# An in-place upgrade changes the app, so its signature no longer matches then.
# macOS checks an app whole when it is first opened, not at each start: the
# upgraded app goes on running, but a copy of it carried to another Mac may be
# refused there.
set -eu

payload=$1
version=$2
out=$3
[ -f "$payload/payload.json" ] || { echo "build_app.sh: $payload holds no payload.json" >&2; exit 1; }

work=$(mktemp -d)
app="$work/CIRIS.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp -a "$payload" "$app/Contents/Resources/payload"

here=$(cd "$(dirname "$0")" && pwd)
target=$(python3 -c "import json;print(json.load(open('$payload/payload.json'))['target'])")
cc -Wall -Wextra -Werror -Os -arch "${target#macos-}" -mmacosx-version-min=12.0 -o "$app/Contents/MacOS/CIRIS" "$here/launcher.c"

# The launcher keeps Python from writing its cache into the app. The payload has
# none for part of the standard library, so make that now, once.
"$app/Contents/Resources/payload/python/bin/python3" -I -m compileall -q -j 0 --invalidation-mode unchecked-hash \
  "$app/Contents/Resources/payload/python/lib" || echo "build_app.sh: not all of Python's own files compile" >&2

cat > "$app/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>CIRIS</string>
  <key>CFBundleDisplayName</key><string>CIRIS</string>
  <key>CFBundleIdentifier</key><string>ai.ciris.desktop</string>
  <key>CFBundleVersion</key><string>$version</string>
  <key>CFBundleShortVersionString</key><string>$version</string>
  <key>CFBundleExecutable</key><string>CIRIS</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>LSMinimumSystemVersion</key><string>12.0</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSMicrophoneUsageDescription</key><string>CIRIS uses the microphone for calls.</string>
  <key>NSCameraUsageDescription</key><string>CIRIS uses the camera for video calls.</string>
  <key>NSLocalNetworkUsageDescription</key><string>CIRIS uses your local network to connect directly to people you're connected with when they are on the same network, to find an AI model on another device in your home, and, only if you switch it on, to ask your router to open a port.</string>
</dict>
</plist>
EOF

if [ -n "${CIRIS_MAC_IDENTITY:-}" ]; then
  python3 -I "$here/sign_app.py" "$app" --identity "$CIRIS_MAC_IDENTITY"
fi

mkdir -p "$out"
dmg="$out/CIRIS-$version-$target.dmg"
ln -s /Applications "$work/Applications"
# `hdiutil create` fails now and then with "Resource busy" on CI runners
# (a transient lock on the scratch image): try a few times.
n=0
until hdiutil create -volname "CIRIS $version" -srcfolder "$work" -ov -format UDZO "$dmg" >/dev/null; do
  n=$((n + 1))
  [ "$n" -lt 4 ] || { echo "build_app.sh: hdiutil create failed $n times" >&2; exit 1; }
  echo "build_app.sh: hdiutil create failed (try $n), retrying" >&2
  sleep $((n * 10))
done
rm -rf "$work"
case "${CIRIS_MAC_IDENTITY:-}" in
  ""|-) ;;
  *) codesign --force --timestamp --sign "$CIRIS_MAC_IDENTITY" "$dmg" ;;
esac
echo "$dmg"
