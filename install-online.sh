#!/bin/sh
# IPTV Gateway online installer for OpenWrt.
#
# Install or update (run again to update to the latest release):
#   wget -qO- https://raw.githubusercontent.com/terryz89/iptv-gateway/main/install-online.sh | sh
# Uninstall (keep config):
#   wget -qO- https://raw.githubusercontent.com/terryz89/iptv-gateway/main/install-online.sh | sh -s -- uninstall
# Uninstall and delete config/data:
#   wget -qO- https://raw.githubusercontent.com/terryz89/iptv-gateway/main/install-online.sh | sh -s -- purge
set -eu

REPO="terryz89/iptv-gateway"
ACTION="${1:-install}"

if command -v apk >/dev/null 2>&1; then
    PKG="apk"
elif command -v opkg >/dev/null 2>&1; then
    PKG="ipk"
else
    echo "error: neither apk nor opkg found; is this OpenWrt?" >&2
    exit 1
fi

case "$ACTION" in
    uninstall|purge)
        /etc/init.d/iptv-gateway stop 2>/dev/null || true
        /etc/init.d/iptv-gateway disable 2>/dev/null || true
        if [ "$PKG" = "apk" ]; then
            apk del iptv-gateway || true
        else
            opkg remove iptv-gateway || true
        fi
        if [ "$ACTION" = "purge" ]; then
            rm -rf /etc/iptv-gateway /var/lib/iptv-gateway
            echo "IPTV Gateway uninstalled, config and data deleted."
        else
            echo "IPTV Gateway uninstalled. Config kept in /etc/iptv-gateway/"
            echo "To delete config too, run again with: purge"
        fi
        ;;
    install|update)
        echo "Fetching latest release info..."
        API="https://api.github.com/repos/$REPO/releases/latest"
        if [ "$PKG" = "apk" ]; then
            PATTERN='iptv-gateway-[0-9.]*-r[0-9]*\.apk'
        else
            PATTERN='iptv-gateway_[0-9.]*_all\.ipk'
        fi
        URL="$(wget -qO- "$API" | grep -o "https://[^\"]*$PATTERN" | head -n 1)"
        if [ -z "$URL" ]; then
            echo "error: could not find $PKG package in latest release" >&2
            exit 1
        fi
        FILE="/tmp/$(basename "$URL")"
        echo "Downloading $URL"
        wget -O "$FILE" "$URL"
        if [ "$PKG" = "apk" ]; then
            apk add --allow-untrusted "$FILE"
        else
            opkg update || true
            opkg install "$FILE"
        fi
        rm -f "$FILE"
        echo ""
        echo "Done. Open LuCI: Services -> IPTV Gateway"
        echo "Or Web admin: http://<router-ip>:7090/"
        ;;
    *)
        echo "usage: $0 [install|update|uninstall|purge]" >&2
        exit 1
        ;;
esac
