#!/usr/bin/env python3
"""Build OpenWrt .ipk packages for mitmcap (opkg, gzip-tar format).

Usage:
    python3 scripts/build_ipk.py                  # default: R4S-style aarch64_generic + LuCI
    python3 scripts/build_ipk.py --all            # all common OpenWrt architectures + LuCI
    python3 scripts/build_ipk.py --arch x86_64    # specific target key(s)
"""
import argparse
import io
import os
import subprocess
import tarfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD = os.environ.get("BUILD_DIR", os.path.join(ROOT, "build"))
VERSION = "1.1.0-1"

# OpenWrt 24.10 official package Architecture values and matching Go cross-compile targets.
# The same arm64 binary is packaged under each OpenWrt arch string because opkg matches
# exact `Architecture` names from /etc/opkg.conf (arch_packages).
TARGETS = {
    "aarch64_generic":          {"goarch": "arm64", "goarm": "", "opkg_arch": "aarch64_generic"},
    "aarch64_cortex-a53":       {"goarch": "arm64", "goarm": "", "opkg_arch": "aarch64_cortex-a53"},
    "aarch64_cortex-a72":       {"goarch": "arm64", "goarm": "", "opkg_arch": "aarch64_cortex-a72"},
    "x86_64":                   {"goarch": "amd64", "goarm": "", "opkg_arch": "x86_64"},
    "arm_cortex-a7_neon-vfpv4": {"goarch": "arm", "goarm": "7", "opkg_arch": "arm_cortex-a7_neon-vfpv4"},
    "mipsel_24kc":              {"goarch": "mipsle", "goarm": "", "opkg_arch": "mipsel_24kc"},
    "mips_24kc":                {"goarch": "mips", "goarm": "", "opkg_arch": "mips_24kc"},
}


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
    return path


def read_files(*names):
    return {n: open(os.path.join(ROOT, "openwrt", n), "rb").read() for n in names}


def build_binary(goarch, goarm, outname):
    binpath = os.path.join(BUILD, outname)
    env = os.environ.copy()
    env.update({
        "GOOS": "linux",
        "GOARCH": goarch,
        "CGO_ENABLED": "0",
        "GOFLAGS": "-buildvcs=false",
    })
    if goarm:
        env["GOARM"] = goarm
    run(["go", "build", "-trimpath", "-ldflags", "-s -w", "-o", binpath, "."], env=env)
    return open(binpath, "rb").read()


def build_service_for_arch(key):
    t = TARGETS[key]
    opkg_arch = t["opkg_arch"]
    outname = "mitmcap-linux-" + key
    binary = build_binary(t["goarch"], t["goarm"], outname)
    files = read_files("mitmcap.init", "mitmcap.config")
    init = files["mitmcap.init"]
    cfg = files["mitmcap.config"]

    postinst = (
        "#!/bin/sh\n"
        "[ -n \"${IPKG_INSTROOT}\" ] && exit 0\n"
        "mkdir -p /etc/mitmcap\n"
        "chmod 700 /etc/mitmcap\n"
        "exit 0\n"
    ).encode()
    control = f"""Package: mitmcap
Version: {VERSION}
Depends: libc, nftables, firewall4
Source: mitmcap
Section: net
Architecture: {opkg_arch}
Installed-Size: {len(binary)//1024}
Maintainer: Mr-xn
Description: MITM capture proxy with CVE-2026-114015 malformed-leaf chain support
"""
    conffiles = b"/etc/config/mitmcap\n"
    return write_ipk(f"mitmcap_{VERSION}_{opkg_arch}.ipk", control, [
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


def build_luci():
    files = read_files("luci-app-mitmcap.json", "acl.json", "capture.js")
    menu = files["luci-app-mitmcap.json"]
    acl = files["acl.json"]
    view = files["capture.js"]
    luci_postinst = (
        "#!/bin/sh\n"
        "[ -n \"${IPKG_INSTROOT}\" ] && exit 0\n"
        "rm -f /tmp/luci-indexcache* 2>/dev/null\n"
        "rm -rf /tmp/luci-modulecache 2>/dev/null\n"
        "exit 0\n"
    ).encode()
    luci_control = f"""Package: luci-app-mitmcap
Version: {VERSION}
Depends: mitmcap, luci-base
Source: mitmcap
Section: luci
Architecture: all
Installed-Size: {(len(menu)+len(acl)+len(view))//1024 + 1}
Maintainer: Mr-xn
Description: LuCI page for mitmcap capture proxy
"""
    return write_ipk(f"luci-app-mitmcap_{VERSION}_all.ipk", luci_control, [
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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--all", action="store_true", help="build all common OpenWrt architectures")
    parser.add_argument("--arch", action="append", choices=sorted(TARGETS.keys()), help="build specific architecture key (repeatable)")
    parser.add_argument("--no-luci", action="store_true", help="skip LuCI package")
    args = parser.parse_args()

    os.makedirs(BUILD, exist_ok=True)
    keys = list(TARGETS.keys()) if args.all else (args.arch or ["aarch64_generic"])
    outputs = [build_service_for_arch(k) for k in keys]
    if not args.no_luci:
        outputs.append(build_luci())
    for o in outputs:
        print("built:", os.path.basename(o))


if __name__ == "__main__":
    main()
