#!/bin/sh
# Does the signed CIRIS.app in a .dmg run, and is it unchanged after it ran?
#
#   check_signed.sh CIRIS.dmg [adhoc]
#
# Under the hardened runtime a missing entitlement shows only when Python loads a
# library or Java compiles, so this starts all of CIRIS. `adhoc` leaves out the one
# question that takes a certificate: does macOS accept the app.
set -eu
dmg=$1

work=$(mktemp -d)
mkdir "$work/mnt"
hdiutil attach "$dmg" -mountpoint "$work/mnt" -nobrowse -quiet
app="$work/CIRIS.app"
cp -Rp "$work/mnt/CIRIS.app" "$work/"
hdiutil detach "$work/mnt" -quiet

codesign --verify --deep --strict --verbose=2 "$app"
[ "${2:-}" = adhoc ] || spctl --assess --type execute --verbose=2 "$app"
"$app/Contents/Resources/payload/jre/bin/java" -version

CIRIS_HOME="$work/home" "$app/Contents/MacOS/CIRIS" --adapter api > "$work/out.txt" 2>&1 &
pid=$!
n=0
until curl -s -o /dev/null --max-time 5 http://127.0.0.1:8080/v1/system/health; do
  n=$((n + 1))
  if [ "$n" -gt 60 ] || ! kill -0 "$pid" 2>/dev/null; then
    echo "check_signed.sh: CIRIS did not come up:" >&2
    tail -60 "$work/out.txt" >&2
    exit 1
  fi
  sleep 5
done
echo "CIRIS answers"
kill "$pid"
wait "$pid" || true

codesign --verify --deep --strict --verbose=2 "$app"
rm -rf "$work"
echo "the signed app runs, and is as it was signed"
