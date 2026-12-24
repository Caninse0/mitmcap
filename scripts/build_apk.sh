#!/bin/sh
# Build OpenWrt 25.12 .apk packages (apk-tools v3 / ADB) for mitmcap.
#
# OpenWrt 25.12 replaced opkg with apk; the .apk container is an ADB archive
# that must be produced by "apk mkpkg" (same applet OpenWrt's
# include/package-pack.mk uses). The on-device apk is minimal (no mkpkg),
# so this script uses a host apk-tools 3 binary.
#
# Usage:
#   APK_BIN=/path/to/apk.static sh scripts/build_apk.sh
#
# APK_BIN defaults to ../tools/apk-tools/sbin/apk.static (Alpine
# apk-tools-static, statically linked, runs on any glibc/musl host).
#
# Notes:
# - Without root the packaged files are recorded with the building user's
#   uid/gid; the embedded post-install scripts chown everything back to
#   root:root on the device.
# - Packages are unsigned: install with
#     apk add --allow-untrusted ./mitmcap-1.1.0-r1.apk ./luci-app-mitmcap-1.1.0-r1.apk

set -e

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="$ROOT/build"
APK_BIN="${APK_BIN:-$ROOT/../tools/apk-tools/sbin/apk.static}"
GOARCH=arm64
ARCH=aarch64_generic
VERSION=1.1.0-r1
PKG=mitmcap
LUCI=luci-app-mitmcap

if [ ! -x "$APK_BIN" ]; then
    echo "ERROR: apk-tools 3 binary not found at $APK_BIN" >&2
    echo "Set APK_BIN to a host apk-tools 3 binary with the mkpkg applet" >&2
    echo "(Alpine apk-tools-static package provides one: sbin/apk.static)" >&2
    exit 1
fi

echo "== 1. cross compile (GOOS=linux GOARCH=$GOARCH CGO_ENABLED=0)"
mkdir -p "$BUILD"
GOOS=linux GOARCH="$GOARCH" CGO_ENABLED=0 \
    go build -trimpath -ldflags "-s -w" -o "$BUILD/$PKG" "$ROOT"

SCRIPTS="$BUILD/apkscripts"
rm -rf "$SCRIPTS" "$BUILD/apkroot"
mkdir -p "$SCRIPTS"

echo "== 2. stage $PKG"
R="$BUILD/apkroot/$PKG"
mkdir -p "$R/etc/config" "$R/etc/init.d" "$R/etc/mitmcap" "$R/usr/bin" "$R/lib/apk/packages"
install -m 755 "$BUILD/$PKG" "$R/usr/bin/$PKG"
install -m 644 "$ROOT/openwrt/mitmcap.config" "$R/etc/config/$PKG"
install -m 755 "$ROOT/openwrt/mitmcap.init" "$R/etc/init.d/$PKG"
chmod 700 "$R/etc/mitmcap"

# OpenWrt apk metadata: package file list + config protection
( cd "$R" && find . -mindepth 1 ! -path "./lib/apk/packages/$PKG.list" | sed 's|^\./|/|' | sort ) \
    > "$R/lib/apk/packages/$PKG.list"
echo "/etc/config/$PKG" > "$R/lib/apk/packages/$PKG.conffiles"
sha=$(sha256sum "$R/etc/config/$PKG" | awk '{print $1}')
echo "/etc/config/$PKG $sha" > "$R/lib/apk/packages/$PKG.conffiles_static"

cat > "$SCRIPTS/$PKG-post-install" << 'EOF'
#!/bin/sh
mkdir -p /etc/mitmcap
chmod 700 /etc/mitmcap
chown -R root:root /etc/mitmcap /etc/config/mitmcap /etc/init.d/mitmcap /usr/bin/mitmcap 2>/dev/null || true
exit 0
EOF
chmod 755 "$SCRIPTS/$PKG-post-install"

echo "== 3. mkpkg $PKG-$VERSION"
"$APK_BIN" mkpkg \
    --info "name:$PKG" \
    --info "version:$VERSION" \
    --info "arch:$ARCH" \
    --info "description:MITM capture proxy with CVE-2026-114015 malformed-leaf chain support" \
    --info "license:MIT" \
    --info "origin:$PKG" \
    --info "url:https://github.com/Mr-xn/mitmcap-CVE-2026-114015" \
    --info "maintainer:mitmcap" \
    --script "post-install:$SCRIPTS/$PKG-post-install" \
    --files "$R" \
    --output "$BUILD/$PKG-$VERSION.apk"

echo "== 4. stage $LUCI"
RL="$BUILD/apkroot/$LUCI"
mkdir -p "$RL/usr/share/luci/menu.d" "$RL/usr/share/rpcd/acl.d" \
    "$RL/www/luci-static/resources/view/$PKG" "$RL/lib/apk/packages"
install -m 644 "$ROOT/openwrt/luci-app-mitmcap.json" "$RL/usr/share/luci/menu.d/$LUCI.json"
install -m 644 "$ROOT/openwrt/acl.json" "$RL/usr/share/rpcd/acl.d/$LUCI.json"
install -m 644 "$ROOT/openwrt/capture.js" "$RL/www/luci-static/resources/view/$PKG/capture.js"

( cd "$RL" && find . -mindepth 1 ! -path "./lib/apk/packages/$LUCI.list" | sed 's|^\./|/|' | sort ) \
    > "$RL/lib/apk/packages/$LUCI.list"

cat > "$SCRIPTS/$LUCI-post-install" << 'EOF'
#!/bin/sh
chown -R root:root /usr/share/luci/menu.d/luci-app-mitmcap.json /usr/share/rpcd/acl.d/luci-app-mitmcap.json /www/luci-static/resources/view/mitmcap 2>/dev/null || true
rm -f /tmp/luci-indexcache* 2>/dev/null
rm -rf /tmp/luci-modulecache 2>/dev/null
exit 0
EOF
chmod 755 "$SCRIPTS/$LUCI-post-install"

echo "== 5. mkpkg $LUCI-$VERSION"
"$APK_BIN" mkpkg \
    --info "name:$LUCI" \
    --info "version:$VERSION" \
    --info "arch:noarch" \
    --info "description:LuCI page for mitmcap capture proxy" \
    --info "license:MIT" \
    --info "origin:$PKG" \
    --info "url:https://github.com/Mr-xn/mitmcap-CVE-2026-114015" \
    --info "maintainer:mitmcap" \
    --info "depends:$PKG luci-base" \
    --script "post-install:$SCRIPTS/$LUCI-post-install" \
    --files "$RL" \
    --output "$BUILD/$LUCI-$VERSION.apk"

echo "== 6. verify"
"$APK_BIN" verify --allow-untrusted "$BUILD/$PKG-$VERSION.apk" "$BUILD/$LUCI-$VERSION.apk"

echo
echo "done:"
ls -l "$BUILD/$PKG-$VERSION.apk" "$BUILD/$LUCI-$VERSION.apk"
