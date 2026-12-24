#!/usr/bin/env python3
"""Build OpenWrt .ipk packages for mitmcap (aarch64_generic, opkg)."""
import io
import os
import subprocess
import tarfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD = os.path.join(ROOT, "build")
VERSION = "1.1.0-1"


def run(cmd, **kw):
    print("+", " ".join(cmd))
    subprocess.check_call(cmd, cwd=ROOT, **kw)


def add_bytes(tar, arcname, data, mode=0o644):
    ti = tarfile.TarInfo(arcname)
    ti.size = len(data)
    ti.mode = mode
    ti.uid = 0
    ti.gid = 0
    ti.uname = "root"
    ti.gname = "root"
    ti.mtime = 0
    tar.addfile(ti, io.BytesIO(data))


def add_dir(tar, arcname, mode=0o755):
    ti = tarfile.TarInfo(arcname)
    ti.type = tarfile.DIRTYPE
    ti.mode = mode
    ti.uid = 0
    ti.gid = 0
    ti.uname = "root"
    ti.gname = "root"
    ti.mtime = 0
    tar.addfile(ti)


def tar_gz(entries):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.GNU_FORMAT) as tar:
        for arcname, data, mode in entries:
            if data is None:
                add_dir(tar, arcname, mode)
            else:
                add_bytes(tar, arcname, data, mode)
    return buf.getvalue()


def write_ipk(filename, control, control_extra, data_entries):
    control_entries = [("./", None, 0o755), ("./control", control.encode(), 0o644)]
    control_entries.extend(control_extra)
    control_tar = tar_gz(control_entries)
    data_tar = tar_gz([("./", None, 0o755)] + data_entries)
    outer = tar_gz([
        ("./debian-binary", b"2.0\n", 0o644),
        ("./data.tar.gz", data_tar, 0o644),
        ("./control.tar.gz", control_tar, 0o644),
    ])
    path = os.path.join(BUILD, filename)
    with open(path, "wb") as f:
        f.write(outer)
    print("wrote", path)


def main():
    os.makedirs(BUILD, exist_ok=True)
    binpath = os.path.join(BUILD, "mitmcap")
    env = os.environ.copy()
    env.update({"GOOS": "linux", "GOARCH": "arm64", "CGO_ENABLED": "0"})
    run(["go", "build", "-trimpath", "-ldflags", "-s -w", "-o", binpath, "."], env=env)
    binary = open(binpath, "rb").read()
    init = open(os.path.join(ROOT, "openwrt", "mitmcap.init"), "rb").read()
    cfg = open(os.path.join(ROOT, "openwrt", "mitmcap.config"), "rb").read()
    menu = open(os.path.join(ROOT, "openwrt", "luci-app-mitmcap.json"), "rb").read()
    acl = open(os.path.join(ROOT, "openwrt", "acl.json"), "rb").read()
    view = open(os.path.join(ROOT, "openwrt", "capture.js"), "rb").read()

    postinst = (
        "#!/bin/sh\n"
        "[ -n \"${IPKG_INSTROOT}\" ] && exit 0\n"
        "mkdir -p /etc/mitmcap\n"
        "chmod 700 /etc/mitmcap\n"
        "exit 0\n"
    ).encode()
    luci_postinst = (
        "#!/bin/sh\n"
        "[ -n \"${IPKG_INSTROOT}\" ] && exit 0\n"
        "rm -f /tmp/luci-indexcache* 2>/dev/null\n"
        "rm -rf /tmp/luci-modulecache 2>/dev/null\n"
        "exit 0\n"
    ).encode()

    control = f"""Package: mitmcap
Version: {VERSION}
Depends: libc, nftables, firewall4
Source: mitmcap
Section: net
Architecture: aarch64_generic
Installed-Size: {len(binary)//1024}
Maintainer: mitmcap
Description: MITM capture proxy with CVE-2026-114015 malformed-leaf chain support
"""
    conffiles = b"/etc/config/mitmcap\n"
    write_ipk("mitmcap_1.1.0-1_aarch64_generic.ipk", control, [
        ("./conffiles", conffiles, 0o644),
        ("./postinst", postinst, 0o755),
    ], [
        ("./etc", None, 0o755),
        ("./etc/config", None, 0o755),
        ("./etc/config/mitmcap", cfg, 0o644),
        ("./etc/init.d", None, 0o755),
        ("./etc/init.d/mitmcap", init, 0o755),
        ("./etc/mitmcap", None, 0o700),
        ("./usr", None, 0o755),
        ("./usr/bin", None, 0o755),
        ("./usr/bin/mitmcap", binary, 0o755),
    ])

    luci_control = f"""Package: luci-app-mitmcap
Version: {VERSION}
Depends: mitmcap, luci-base
Source: mitmcap
Section: luci
Architecture: all
Installed-Size: {(len(menu)+len(acl)+len(view))//1024 + 1}
Maintainer: mitmcap
Description: LuCI page for mitmcap capture proxy
"""
    write_ipk("luci-app-mitmcap_1.1.0-1_all.ipk", luci_control, [
        ("./postinst", luci_postinst, 0o755),
    ], [
        ("./usr", None, 0o755),
        ("./usr/share", None, 0o755),
        ("./usr/share/luci", None, 0o755),
        ("./usr/share/luci/menu.d", None, 0o755),
        ("./usr/share/luci/menu.d/luci-app-mitmcap.json", menu, 0o644),
        ("./usr/share/rpcd", None, 0o755),
        ("./usr/share/rpcd/acl.d", None, 0o755),
        ("./usr/share/rpcd/acl.d/luci-app-mitmcap.json", acl, 0o644),
        ("./www", None, 0o755),
        ("./www/luci-static", None, 0o755),
        ("./www/luci-static/resources", None, 0o755),
        ("./www/luci-static/resources/view", None, 0o755),
        ("./www/luci-static/resources/view/mitmcap", None, 0o755),
        ("./www/luci-static/resources/view/mitmcap/capture.js", view, 0o644),
    ])


if __name__ == "__main__":
    main()
