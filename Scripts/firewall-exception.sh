#!/bin/bash
# Adds an exception for your tunnels to the firewall of another VPN, such as
# NordVPN, and loads it again at every start of the Mac.
# docs/firewall-exception.md explains how to write the rules file.
#
#   sudo ./firewall-exception.sh install RULES_FILE   install the rules, or replace them
#   sudo ./firewall-exception.sh show                 show the loaded rules
#   sudo ./firewall-exception.sh uninstall            remove the rules and the installed files
#
# install copies this script and the rules to a folder that only root can
# change, because the launch daemon runs them as root. The daemon calls
# "firewall-exception.sh load".
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin

ANCHOR=main/old-vpn-app
LABEL=io.alberti42.old-vpn-app.firewall-exception
DEST="/Library/Application Support/$LABEL"
RULES="$DEST/rules.conf"
SCRIPT="$DEST/firewall-exception.sh"
PLIST="/Library/LaunchDaemons/$LABEL.plist"

fail() { echo "$*" >&2; exit 1; }

usage() { fail "usage: sudo $0 install RULES_FILE | show | uninstall"; }

need_root() { [ "$(id -u)" = 0 ] || fail "Run this command with sudo."; }

# Runs pfctl, and prints its messages only if it fails: it prints warnings
# also when it succeeds.
quiet_pfctl() {
    local output
    output=$(pfctl "$@" 2>&1) || fail "$output"
}

load() { quiet_pfctl -a "$ANCHOR" -f "$RULES"; }

show() {
    local rules
    rules=$(pfctl -a "$ANCHOR" -sr 2>/dev/null) || true
    echo "Rules in $ANCHOR:"
    echo "${rules:-none}"
    case "$(pfctl -sr 2>/dev/null || true)" in
        *'anchor "main/*"'*) echo "The active firewall evaluates them." ;;
        *) echo "The active firewall does not evaluate them: no VPN that uses the anchor main/* is connected." ;;
    esac
}

write_plist() {
    cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>$LABEL</string>
	<key>ProgramArguments</key>
	<array>
		<string>/bin/bash</string>
		<string>$SCRIPT</string>
		<string>load</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>StandardErrorPath</key>
	<string>/var/log/$LABEL.log</string>
</dict>
</plist>
EOF
    chown root:wheel "$PLIST"
    chmod 644 "$PLIST"
}

[ $# -ge 1 ] || usage
case "$1" in
    install)
        [ $# -eq 2 ] || usage
        [ -f "$2" ] || fail "No such file: $2"
        # -n: check the rules without loading them.
        quiet_pfctl -n -a "$ANCHOR" -f "$2"
        need_root
        install -d -o root -g wheel -m 755 "$DEST"
        [ "${BASH_SOURCE[0]}" -ef "$SCRIPT" ] || install -o root -g wheel -m 755 "${BASH_SOURCE[0]}" "$SCRIPT"
        [ "$2" -ef "$RULES" ] || install -o root -g wheel -m 644 "$2" "$RULES"
        load
        launchctl bootout "system/$LABEL" 2>/dev/null || true
        write_plist
        launchctl bootstrap system "$PLIST"
        echo "Installed. The rules are loaded now and at every start of the Mac."
        show
        ;;
    load)
        need_root
        load
        ;;
    show)
        need_root
        show
        ;;
    uninstall)
        need_root
        launchctl bootout "system/$LABEL" 2>/dev/null || true
        quiet_pfctl -a "$ANCHOR" -F rules
        rm -f "$PLIST" "$RULES" "$SCRIPT" "/var/log/$LABEL.log"
        [ ! -d "$DEST" ] || rmdir "$DEST"
        echo "Removed the rules in $ANCHOR and the installed files."
        ;;
    *) usage ;;
esac
