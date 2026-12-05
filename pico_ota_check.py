#!/usr/bin/env python3
"""
PICO OS / PICO Space Pro (swan) OTA Full Package URL Checker.
Reverse-engineered from SystemUpdate2.apk (com.picovr.updatesystem).

Usage examples:
  1. Query the latest full OTA package for PICO Space Pro (swan):
     python pico_ota_check.py

  2. Read connected device properties via ADB and fetch the latest full OTA package
     (falls back to a baseline version automatically if the device is already up to date):
     python pico_ota_check.py --adb
     python pico_ota_check.py --adb -s <SERIAL>

  3. Query other PICO headsets (e.g., sparrow / PICO 4 Ultra):
     python pico_ota_check.py --device sparrow --os-version 5.10.0 --buildtype user_sek

  4. Verify returned CDN URLs via HTTP HEAD or print raw JSON response:
     python pico_ota_check.py --verify
     python pico_ota_check.py --json
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Dict, Optional


API_BASE_RELEASE = "https://iot.smartisan.com"
OTA_CHECK_PATH = "/open/v3/ota/check"


@dataclass(frozen=True)
class DevicePreset:
    product: str
    access_key: str
    secret_key: str
    default_model: str
    default_buildtype: str
    default_base_os: str
    default_base_rom: str


# Static constants extracted from com.picovr.updatesystem.Utilities
DEVICE_PRESETS: Dict[str, DevicePreset] = {
    "swan": DevicePreset(
        product="swan",
        access_key="swan",
        secret_key="ea49380e9b28cdce9ebc9a86a2bece0b",
        default_model="B3110",
        default_buildtype="user_ksa",
        default_base_os="6.0.0",
        default_base_rom="c000_rf01_bv1.0.0_sv6.0.0_202611010000_swan_b10000_user",
    ),
    "sparrow": DevicePreset(
        product="sparrow",
        access_key="sparrow",
        secret_key="704e4b99392d8cf6b069467582e5e510",
        default_model="A9210",
        default_buildtype="user_k",
        default_base_os="5.10.0",
        default_base_rom="5.10.0",
    ),
    "phoenix": DevicePreset(
        product="Phoenix",
        access_key="Phoenix",
        secret_key="159f4d7322318a36c1b77837f7568c0c",
        default_model="A8110",
        default_buildtype="user",
        default_base_os="5.0.0",
        default_base_rom="5.0.0",
    ),
    "hawk": DevicePreset(
        product="hawk",
        access_key="hawk",
        secret_key="0173e4f8b93af57ead29bf1287261715",
        default_model="A8E10",
        default_buildtype="user",
        default_base_os="5.0.0",
        default_base_rom="5.0.0",
    ),
    "neo3": DevicePreset(
        product="Pico_Neo_3",
        access_key="Pico_Neo_3",
        secret_key="50298ef2480372dae9e6cd430009efcd",
        default_model="A7H10",
        default_buildtype="user",
        default_base_os="5.0.0",
        default_base_rom="5.0.0",
    ),
    "g3": DevicePreset(
        product="PICO_G3",
        access_key="PICO_G3",
        secret_key="d22def96977260f2c243fe9888f7c3b8",
        default_model="A7Q10",
        default_buildtype="user",
        default_base_os="5.0.0",
        default_base_rom="5.0.0",
    ),
    "g2_4k": DevicePreset(
        product="Pico_G2_4K",
        access_key="Pico_G2_4K",
        secret_key="4009d3356cf795ded9d69833c2735bbb",
        default_model="A7510",
        default_buildtype="user",
        default_base_os="4.0.0",
        default_base_rom="4.0.0",
    ),
}


def compute_signature(
    access_key: str,
    secret_key: str,
    method: str,
    query: str,
    body_str: str,
) -> str:
    """Replicates AbstractOtaRequest.getSignature / sign (MD5 + HMAC-SHA256 + Base64)."""
    parts = query.split("&")
    parts.sort()
    sorted_query = "&".join(parts)
    str_to_sign = f"{method}\n{sorted_query}\n"
    if body_str:
        body_md5 = hashlib.md5(body_str.encode("utf-8")).hexdigest().lower()
        str_to_sign += f"{body_md5}\n"
    mac = hmac.new(
        secret_key.encode("utf-8"),
        str_to_sign.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    b64 = base64.b64encode(mac).decode("ascii")
    return f"{access_key}:{b64}"


def derive_buildtype_from_props(props: Dict[str, str], product: str) -> str:
    """Replicates buildType derivation logic from OtaContextImpl.<init>."""
    build_type = props.get("ro.build.type", "user")
    pico_tag = props.get("ro.pico.tag", "")
    sb = build_type

    if pico_tag:
        sb += f"_{pico_tag}"
    else:
        sec_tag = props.get("ro.secure.boot.tag", "")
        ota_ver = props.get("ro.pico.ota.version", "")
        rom_ver = ota_ver or props.get("ro.pvr.internal.version", "")
        same_ota = (ota_ver == rom_ver)
        is_sec = sec_tag.lower() == "true" or sec_tag == "1"
        if is_sec:
            sb += "_se"
            if same_ota and build_type == "user":
                sb += "k"
        elif same_ota and build_type == "user":
            sb += "_k"

    if product in ("swan", "swanbox"):
        if build_type == "user":
            if pico_tag and pico_tag.strip():
                return f"{build_type}_ksa"
            return f"{build_type}_sa"
        return build_type
    return sb


def read_adb_props(serial: Optional[str] = None) -> Dict[str, str]:
    """Reads Android system properties from a connected device via ADB."""
    cmd = ["adb"]
    if serial:
        cmd.extend(["-s", serial])
    cmd.extend(["shell", "getprop"])
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip() or f"exit code {proc.returncode}"
        raise RuntimeError(detail)
    props: Dict[str, str] = {}
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line.startswith("[") and "]: [" in line and line.endswith("]"):
            k, v = line[1:-1].split("]: [", 1)
            props[k] = v
    return props


def request_ota_check(
    *,
    base_url: str,
    access_key: str,
    secret_key: str,
    product: str,
    model: str,
    os_version: str,
    rom_version: str,
    buildtime: str,
    buildtype: str,
    udid: str,
    did: str,
    flag: str = "1",
    bc_flag: int = 2,
    country_code: str = "CN",
    language: str = "zh-rCN",
) -> Dict[str, Any]:
    """Sends a signed POST request to the PICO OTA check endpoint."""
    payload = {
        "apps": {},
        "bc_flag": bc_flag,
        "buildtime": buildtime,
        "buildtype": buildtype,
        "channel": "",
        "country_code": country_code,
        "did": did,
        "flag": flag,  # "1" requests a full OTA package, "0" allows incremental packages
        "language": language,
        "model": model,
        "os_version": os_version,
        "product": product,
        "product_name": product,
        "rom_version": rom_version,
        "udid": udid,
    }
    body_str = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    signature = compute_signature(access_key, secret_key, "POST", "", body_str)
    headers = {
        "Cache-Control": "no-cache",
        "Content-Type": "application/json",
        "X-Signature": signature,
        "User-Agent": f"Dalvik/2.1.0 (Linux; U; Android 16; {model})",
    }
    if did:
        headers["did"] = did
    if udid:
        headers["sn"] = udid

    url = f"{base_url.rstrip('/')}{OTA_CHECK_PATH}"
    req = urllib.request.Request(url, data=body_str.encode("utf-8"), headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=20) as resp:
        raw = resp.read().decode("utf-8", "replace")
        return json.loads(raw)


def verify_url_head(url: str) -> str:
    """Performs an HTTP HEAD request to verify package availability and size."""
    req = urllib.request.Request(url, method="HEAD")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            length = resp.headers.get("Content-Length", "unknown")
            return f"HTTP {resp.status} (Content-Length: {length})"
    except urllib.error.HTTPError as e:
        return f"HTTP {e.code}"
    except Exception as e:
        return f"Error: {e}"


def format_size(num_bytes: int) -> str:
    gib = num_bytes / (1024 ** 3)
    mib = num_bytes / (1024 ** 2)
    return f"{gib:.2f} GiB ({num_bytes:,} bytes)" if gib >= 1 else f"{mib:.2f} MiB ({num_bytes:,} bytes)"


def main() -> int:
    parser = argparse.ArgumentParser(description="Query official PICO OS full OTA download links")
    parser.add_argument(
        "--device",
        choices=sorted(DEVICE_PRESETS.keys()),
        default="swan",
        help="Device codename preset (default: swan / PICO Space Pro)",
    )
    parser.add_argument("--adb", action="store_true", help="Read device properties from a connected ADB device")
    parser.add_argument("-s", "--serial", default=None, help="Specific ADB device serial number")
    parser.add_argument("--os-version", default=None, help="Reported OS version (e.g., 6.0.0)")
    parser.add_argument("--rom-version", default=None, help="Reported internal ROM version string")
    parser.add_argument("--buildtime", default=None, help="Reported UTC build timestamp in seconds")
    parser.add_argument("--buildtype", default=None, help="Build type (e.g., user_ksa for swan)")
    parser.add_argument("--model", default=None, help="Device model (e.g., B3110)")
    parser.add_argument("--udid", default="0000000000000000", help="Device serial number / UDID")
    parser.add_argument("--did", default="", help="Device DID (optional)")
    parser.add_argument("--country", default="CN", help="Country/region code (default: CN)")
    parser.add_argument("--bc-flag", type=int, default=2, choices=[1, 2], help="1=Enterprise (ToB), 2=Consumer (ToC)")
    parser.add_argument("--flag", default="1", choices=["0", "1"], help="1=Full OTA package, 0=Default/Incremental")
    parser.add_argument("--base-url", default=API_BASE_RELEASE, help="OTA server base URL")
    parser.add_argument("--verify", action="store_true", help="Verify returned URLs with an HTTP HEAD request")
    parser.add_argument("--json", action="store_true", help="Print raw JSON response from server")

    args = parser.parse_args()
    preset = DEVICE_PRESETS[args.device]

    model = args.model or preset.default_model
    buildtype = args.buildtype or preset.default_buildtype
    os_version = args.os_version or preset.default_base_os
    rom_version = args.rom_version or preset.default_base_rom
    buildtime = args.buildtime or "1700000000"
    udid = args.udid
    country = args.country

    if args.adb:
        try:
            props = read_adb_props(args.serial)
        except Exception as e:
            print(f"[!] Failed to read device properties via ADB: {e}", file=sys.stderr)
            return 1

        prod_prop = props.get("ro.product.name") or props.get("ro.product.device") or ""
        if prod_prop.lower() in DEVICE_PRESETS and args.device == "swan":
            preset = DEVICE_PRESETS[prod_prop.lower()]

        model = args.model or props.get("ro.product.model") or preset.default_model
        udid = props.get("ro.serialno") or udid
        country = args.country or props.get("ro.build.os.region") or "CN"
        buildtype = args.buildtype or derive_buildtype_from_props(props, preset.product)
        adb_current_os = props.get("ro.build.display.id") or props.get("ro.pui.build.version")
        adb_rom = props.get("ro.pico.ota.version") or props.get("ro.pvr.internal.version")
        adb_bt = props.get("ro.vendor.build.date.utc") or props.get("ro.build.date.utc")

        if not args.os_version and adb_current_os:
            os_version = adb_current_os
        if not args.rom_version and adb_rom:
            rom_version = adb_rom
        if not args.buildtime and adb_bt:
            buildtime = adb_bt

        if not args.json:
            print(
                f"[*] Connected ADB device: product={preset.product}, model={model}, sn={udid}, "
                f"current_os={adb_current_os}, buildtype={buildtype}"
            )

    try:
        result = request_ota_check(
            base_url=args.base_url,
            access_key=preset.access_key,
            secret_key=preset.secret_key,
            product=preset.product,
            model=model,
            os_version=os_version,
            rom_version=rom_version,
            buildtime=buildtime,
            buildtype=buildtype,
            udid=udid,
            did=args.did,
            flag=args.flag,
            bc_flag=args.bc_flag,
            country_code=country,
        )
    except urllib.error.HTTPError as e:
        err = e.read().decode("utf-8", "replace")
        print(f"[!] HTTP Error {e.code}: {err}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"[!] Request failed: {e}", file=sys.stderr)
        return 1

    # If the ADB device is already on the latest OS version (empty task list),
    # retry with the preset baseline version to retrieve the current full OTA URL.
    if (
        args.adb
        and not args.os_version
        and not result.get("data")
        and os_version != preset.default_base_os
    ):
        if not args.json:
            print(
                f"[*] Device is already on {os_version}; retrying with baseline version "
                f"{preset.default_base_os} to fetch the latest full OTA package..."
            )
        result = request_ota_check(
            base_url=args.base_url,
            access_key=preset.access_key,
            secret_key=preset.secret_key,
            product=preset.product,
            model=model,
            os_version=preset.default_base_os,
            rom_version=preset.default_base_rom,
            buildtime="1700000000",
            buildtype=buildtype,
            udid=udid,
            did=args.did,
            flag=args.flag,
            bc_flag=args.bc_flag,
            country_code=country,
        )

    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0

    data = result.get("data")
    if not data or not data.get("package"):
        print(f"[!] No update package returned: code={result.get('code')}, errmsg={result.get('errmsg')}")
        return 0

    meta = data.get("meta") or {}
    print("\n================ OTA Metadata ================")
    print(f"Target Version : {meta.get('version')} ({meta.get('version_type')}, {meta.get('publish_type')})")
    print(f"Build Time     : {meta.get('buildtime')}")
    desc = (meta.get("desc_text") or "").strip()
    if desc:
        print("Release Notes  :")
        for line in desc.splitlines():
            print(f"  {line}")

    for idx, pkg in enumerate(data.get("package", []), 1):
        print(f"\n================ Package #{idx} ================")
        print(f"File Name      : {pkg.get('name')}")
        size = int(pkg.get("size") or 0)
        print(f"File Size      : {format_size(size)}")
        print(f"MD5            : {pkg.get('md5')}")
        main_url = pkg.get("url") or ""
        status_str = f"  [{verify_url_head(main_url)}]" if (args.verify and main_url) else ""
        print(f"Primary URL    : {main_url}{status_str}")
        bak_urls = pkg.get("bak_urls") or []
        if bak_urls:
            print("Backup URLs    :")
            for bu in bak_urls:
                b_status = f"  [{verify_url_head(bu)}]" if args.verify else ""
                print(f"  - {bu}{b_status}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
