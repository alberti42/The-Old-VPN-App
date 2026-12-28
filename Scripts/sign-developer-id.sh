#!/usr/bin/env bash
# Signs The Old VPN App.app for distribution with Developer ID, after a build with
# CODE_SIGNING_ALLOWED=NO. Embeds the two Developer ID provisioning profiles
# and signs, from the inside out: Sparkle's helpers and framework, the login
# item helper, the system extension, the app. Sparkle's parts keep their own
# entitlements. Each other part gets the entitlements of its source file,
# with the build settings filled in, packet-tunnel-provider changed to
# packet-tunnel-provider-systemextension (the value Developer ID profiles
# allow), and the application identifier that the profile names.
#
# Team and app IDs come from Sources/WireGuardApp/Config/Developer.xcconfig.
#
# Usage: Scripts/sign-developer-id.sh APP IDENTITY APP_PROFILE EXTENSION_PROFILE
#   e.g. Scripts/sign-developer-id.sh "build/.../The Old VPN App.app" \
#          "Developer ID Application: Andrea Alberti (9V3X7C8VCK)" app.provisionprofile ext.provisionprofile
set -euo pipefail

APP=${1:?usage: sign-developer-id.sh APP IDENTITY APP_PROFILE EXTENSION_PROFILE}
IDENTITY=${2:?identity missing}
APP_PROFILE=${3:?app profile missing}
EXT_PROFILE=${4:?extension profile missing}

ROOT=$(cd "$(dirname "$0")/.." && pwd)
XCCONFIG="$ROOT/Sources/WireGuardApp/Config/Developer.xcconfig"
setting() { sed -n "s/^$1[[:space:]]*=[[:space:]]*//p" "$XCCONFIG" | tr -d '[:space:]'; }
TEAM=$(setting DEVELOPMENT_TEAM)
APP_ID=$(setting APP_ID_MACOS)
[ -n "$TEAM" ] && [ -n "$APP_ID" ] || { echo "DEVELOPMENT_TEAM or APP_ID_MACOS missing in $XCCONFIG" >&2; exit 1; }
EXT_ID="$APP_ID.network-extension"

HELPER="$APP/Contents/Library/LoginItems/WireGuardLoginItemHelper.app"
SPARKLE="$APP/Contents/Frameworks/Sparkle.framework"
EXT="$APP/Contents/Library/SystemExtensions/$EXT_ID.systemextension"
for d in "$HELPER" "$EXT" "$SPARKLE"; do [ -d "$d" ] || { echo "not found: $d" >&2; exit 1; }; done

TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

# The profile must be for this team and bundle ID.
check_profile() { # profile, bundle id
    security cms -D -i "$1" > "$TMP/profile.plist"
    local id
    id=$(/usr/libexec/PlistBuddy -c "Print :Entitlements:com.apple.application-identifier" "$TMP/profile.plist")
    [ "$id" = "$TEAM.$2" ] || { echo "$1 is for $id, not $TEAM.$2" >&2; exit 1; }
}

# entitlements SOURCE BUNDLE_ID OUT [with-application-identifier]
entitlements() {
    sed -e "s/\$(DEVELOPMENT_TEAM)/$TEAM/g" \
        -e "s/\$(APP_ID_MACOS)/$APP_ID/g" \
        -e 's|<string>packet-tunnel-provider</string>|<string>packet-tunnel-provider-systemextension</string>|' \
        "$1" > "$3"
    if [ "${4:-}" = with-application-identifier ]; then
        /usr/libexec/PlistBuddy \
            -c "Add :com.apple.application-identifier string $TEAM.$2" \
            -c "Add :com.apple.developer.team-identifier string $TEAM" "$3" >/dev/null
    fi
    plutil -lint -s "$3"
}

sign() { # entitlements, path
    codesign --force --options runtime --timestamp \
        --entitlements "$1" --sign "$IDENTITY" "$2"
}

check_profile "$APP_PROFILE" "$APP_ID"
check_profile "$EXT_PROFILE" "$EXT_ID"

entitlements "$ROOT/Sources/WireGuardApp/UI/macOS/LoginItemHelper/LoginItemHelper.entitlements" \
    "$APP_ID.login-item-helper" "$TMP/helper.entitlements"
entitlements "$ROOT/Sources/WireGuardNetworkExtension/WireGuardNetworkExtension_macOS.entitlements" \
    "$EXT_ID" "$TMP/extension.entitlements" with-application-identifier
entitlements "$ROOT/Sources/WireGuardApp/UI/macOS/WireGuard.entitlements" \
    "$APP_ID" "$TMP/app.entitlements" with-application-identifier

# Remove signatures left by the build, so that no stale one is kept. Sparkle's
# are kept: Sparkle ships its framework signed, and the downloader service
# keeps its entitlements through --preserve-metadata below.
find "$APP" -path "$SPARKLE" -prune -o -name _CodeSignature -type d -prune -exec rm -rf {} +

cp "$EXT_PROFILE" "$EXT/Contents/embedded.provisionprofile"
cp "$APP_PROFILE" "$APP/Contents/embedded.provisionprofile"

# Sparkle, from the inside out, as its documentation prescribes for Developer ID.
SV="$SPARKLE/Versions/B"
for code in "$SV/XPCServices/Installer.xpc" "$SV/Autoupdate" "$SV/Updater.app"; do
    codesign --force --options runtime --timestamp --sign "$IDENTITY" "$code"
done
codesign --force --options runtime --timestamp --preserve-metadata=entitlements --sign "$IDENTITY" "$SV/XPCServices/Downloader.xpc"
codesign --force --options runtime --timestamp --sign "$IDENTITY" "$SPARKLE"

sign "$TMP/helper.entitlements" "$HELPER"
sign "$TMP/extension.entitlements" "$EXT"
sign "$TMP/app.entitlements" "$APP"

codesign --verify --deep --strict --verbose=2 "$APP"

# macOS refuses to launch an app whose entitlements the profile does not allow,
# and codesign does not check that.
for code in "$APP" "$EXT"; do
    codesign -d --entitlements - --xml "$code" > "$TMP/signed.entitlements" 2>/dev/null
    value=$(/usr/libexec/PlistBuddy -c "Print :com.apple.developer.networking.networkextension:0" "$TMP/signed.entitlements" 2>/dev/null || true)
    [ "$value" = packet-tunnel-provider-systemextension ] || { echo "$code has the network extension entitlement '$value'" >&2; exit 1; }
done
for code in "$APP" "$EXT" "$HELPER"; do
    codesign -d --entitlements - --xml "$code" > "$TMP/signed.entitlements" 2>/dev/null
    if grep -q get-task-allow "$TMP/signed.entitlements"; then echo "$code can be debugged (get-task-allow)" >&2; exit 1; fi
done
echo "Signed $APP for Developer ID ($TEAM, $APP_ID)."
