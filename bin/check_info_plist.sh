#!/usr/bin/env bash
#
# check_info_plist.sh — Check the Info.plist of the built app.
#
# Usage:
#   bin/check_info_plist.sh "build-dist/Build/Products/Release/The Old VPN App.app"
#
# Fails if a value differs from the one below:
#   - CFBundleIdentifier, SUFeedURL and SUPublicEDKey: installed copies depend
#     on them. If the feed moves, every installed copy stops receiving
#     updates. If the key changes, every installed copy rejects the updates.
#   - SUEnableAutomaticChecks and SUAllowsAutomaticUpdates, both false: the
#     app checks for updates only while "Notify on New Updates" is ticked, and
#     installs an update only when the user clicks "Install Update".
#
# Runs on an unsigned build; .github/workflows/check.yml and draft-release.yml
# run it after the build.
set -euo pipefail

APP=${1:?usage: check_info_plist.sh APP}
PLIST="$APP/Contents/Info.plist"
[ -f "$PLIST" ] || { echo "not found: $PLIST" >&2; exit 1; }

failed=0
expect() { # key, expected value
    local value
    value=$(/usr/libexec/PlistBuddy -c "Print :$1" "$PLIST" 2>/dev/null) || value="(missing)"
    if [ "$value" = "$2" ]; then
        echo "ok   $1 = $value"
    else
        echo "FAIL $1 = $value, expected $2" >&2
        failed=1
    fi
}

expect CFBundleIdentifier       io.alberti42.wireguard.macos
expect SUFeedURL                https://raw.githubusercontent.com/alberti42/wireguard-apple/main/Releases/appcast.xml
expect SUPublicEDKey            ciTNGzA+X0xpQnHJugFNdZLfGcC6m1+nBMb17e68jZs=
expect SUEnableAutomaticChecks  false
expect SUAllowsAutomaticUpdates false

exit $failed
