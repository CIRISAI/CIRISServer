#!/bin/sh
# Have Apple check a signed .dmg, and fix Apple's answer to it.
#
#   NOTARY_KEY_P8 (the key's text), NOTARY_KEY_ID, NOTARY_ISSUER_ID  notarize.sh CIRIS.dmg
#
# Apple usually answers within minutes. A team's first submissions can take hours:
# then this stops after an hour, and the file can be sent again later.
set -eu
umask 077
dmg=$1
: "${NOTARY_KEY_P8:?is empty: the mac-signing environment holds it, and the caller passes it on}"
: "${NOTARY_KEY_ID:?is empty: a variable of the mac-signing environment}"
: "${NOTARY_ISSUER_ID:?is empty: a variable of the mac-signing environment}"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
printf '%s\n' "$NOTARY_KEY_P8" > "$work/key.p8"
notary() { cmd=$1; shift; xcrun notarytool "$cmd" "$@" --key "$work/key.p8" --key-id "$NOTARY_KEY_ID" --issuer "$NOTARY_ISSUER_ID"; }

ok=0
notary submit "$dmg" --wait --timeout 60m --output-format json > "$work/answer.json" || ok=$?
cat "$work/answer.json"; echo
field() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get(sys.argv[2], ""))' "$work/answer.json" "$1" 2>/dev/null || true; }
id=$(field id)
status=$(field status)
# The log also says what Apple only warns about.
[ -z "$id" ] || notary log "$id" || true
[ "$ok" = 0 ] && [ "$status" = Accepted ] || {
  echo "notarize.sh: Apple's notary said '${status:-nothing}' (submission ${id:-unknown}, exit $ok)" >&2
  exit 1
}

# The ticket can be a moment behind the answer.
n=0
until xcrun stapler staple "$dmg"; do
  n=$((n + 1))
  [ "$n" -lt 5 ] || exit 1
  sleep $((n * 15))
done
spctl --assess --type open --context context:primary-signature --verbose=2 "$dmg"
