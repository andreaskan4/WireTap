#!/usr/bin/env bash
# Adds "Wiretap" to your applications menu (only for your user, no sudo needed).
# Run it again after moving the project folder.   Remove:  ./install-app.sh --uninstall
set -e
DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
APPS="$HOME/.local/share/applications"
FILE="$APPS/wiretap.desktop"
OLD="$APPS/packet-sniffer.desktop"   # entry from before the rename

if [ "$1" = "--uninstall" ]; then
    rm -f "$FILE" "$OLD"
    command -v update-desktop-database >/dev/null && update-desktop-database "$APPS" || true
    echo "Removed $FILE"
    exit 0
fi

rm -f "$OLD"
chmod +x "$DIR/launch.sh"
mkdir -p "$APPS"
cat > "$FILE" <<EOF
[Desktop Entry]
Type=Application
Name=Wiretap
GenericName=Network monitor
Comment=See which devices on your network talk to whom
Exec="$DIR/launch.sh"
Icon=$DIR/icon.svg
Terminal=false
Categories=Network;Monitor;
Keywords=wiretap;network;sniffer;packets;traffic;devices;scapy;
StartupNotify=false
Actions=Quit;

[Desktop Action Quit]
Name=Quit Wiretap
Exec="$DIR/launch.sh" --quit
EOF
chmod +x "$FILE"
command -v desktop-file-validate >/dev/null && desktop-file-validate "$FILE" || true
command -v update-desktop-database >/dev/null && update-desktop-database "$APPS" || true
echo "Installed: $FILE"
echo "Find 'Wiretap' in your applications menu (you can pin it to the dock)."
