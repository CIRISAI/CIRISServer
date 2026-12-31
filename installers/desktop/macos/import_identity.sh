#!/bin/sh
# Put the Developer ID certificate into a keychain of its own, for this CI job only.
#
#   MAC_CERT_P12 (base64) and MAC_CERT_PASSWORD from the environment;
#   prints the identity's hash, which build_app.sh takes as CIRIS_MAC_IDENTITY.
#
# The job removes the keychain when it is done: security delete-keychain "$RUNNER_TEMP/ciris-signing.keychain-db"
set -eu
umask 077
: "${MAC_CERT_P12:?is empty: the mac-signing environment holds it, and the caller passes it on}"
: "${MAC_CERT_PASSWORD:?is empty: the mac-signing environment holds it, and the caller passes it on}"

keychain="$RUNNER_TEMP/ciris-signing.keychain-db"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
pass=$(openssl rand -hex 24)

security create-keychain -p "$pass" "$keychain"
security set-keychain-settings -lut 21600 "$keychain"
security unlock-keychain -p "$pass" "$keychain"

# Apple's intermediate, which an export from Xcode leaves out.
curl -fsS --retry 5 https://www.apple.com/certificateauthority/DeveloperIDG2CA.cer -o "$work/g2.cer"
echo "f16cd3c54c7f83cea4bf1a3e6a0819c8aaa8e4a1528fd144715f350643d2df3a  $work/g2.cer" | shasum -a 256 -c - >&2
security import "$work/g2.cer" -k "$keychain" >&2

printf '%s' "$MAC_CERT_P12" | base64 -d > "$work/cert.p12"
security import "$work/cert.p12" -k "$keychain" -P "$MAC_CERT_PASSWORD" -T /usr/bin/codesign >&2
# Without this, codesign waits for a click on "Allow".
security set-key-partition-list -S apple-tool:,apple: -s -k "$pass" "$keychain" >/dev/null
# shellcheck disable=SC2046 # one keychain per word, unquoted on purpose
security list-keychains -d user -s "$keychain" $(security list-keychains -d user | tr -d '"')

found=$(security find-identity -v -p codesigning "$keychain" | grep '"Developer ID Application: ' || true)
echo "$found" >&2
[ "$(printf '%s\n' "$found" | grep -c .)" = 1 ] || {
  echo "import_identity.sh: want one valid Developer ID Application identity in MAC_CERT_P12" >&2
  exit 1
}
printf '%s\n' "$found" | awk '{print $2}'
