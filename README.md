# pico_ota_checker

A lightweight, zero-dependency Python CLI tool to query official **PICO OS / Space OS** full OTA firmware download links, MD5 checksums, and release notes directly from PICO's OTA update service.

## Features

- **Zero External Dependencies**: Built entirely on the Python 3 standard library.
- **Full OTA Package Retrieval**: Requests full firmware `.zip` packages (`flag="1"`) along with primary and backup CDN mirror URLs.
- **Multi-Device Presets**: Built-in presets for PICO Space Pro (`swan`), PICO 4 Ultra (`sparrow`), PICO 4 (`phoenix`), PICO 4 Pro (`hawk`), PICO Neo 3 (`neo3`), PICO G3 (`g3`), and PICO G2 4K (`g2_4k`).
- **ADB Auto-Detection**: Optionally reads live system properties via `adb` and automatically falls back to a baseline version if the connected headset is already on the latest release, allowing you to still retrieve the full OTA package for the current OS version.
- **Link Verification & JSON Output**: Supports HTTP `HEAD` verification (`--verify`) and raw JSON output (`--json`) for automation pipelines.

## Requirements

- **Python 3.8+**
- *(Optional)* `adb` in `PATH` when using `--adb`

## Supported Devices

| Preset (`--device`) | Device Name | Product Identifier | Default Model | Default Build Type |
| :--- | :--- | :--- | :--- | :--- |
| `swan` *(default)* | PICO Space Pro | `swan` | `B3110` | `user_ksa` |
| `sparrow` | PICO 4 Ultra | `sparrow` | `A9210` | `user_k` |
| `phoenix` | PICO 4 | `Phoenix` | `A8110` | `user` |
| `hawk` | PICO 4 Pro | `hawk` | `A8E10` | `user` |
| `neo3` | PICO Neo 3 | `Pico_Neo_3` | `A7H10` | `user` |
| `g3` | PICO G3 | `PICO_G3` | `A7Q10` | `user` |
| `g2_4k` | PICO G2 4K | `Pico_G2_4K` | `A7510` | `user` |

## Quick Start

### 1. Query the latest full OTA package for PICO Space Pro (`swan`)

```bash
python pico_ota_check.py
```

### 2. Query and verify CDN download links via HTTP `HEAD`

```bash
python pico_ota_check.py --verify
```

### 3. Detect a connected headset via ADB

```bash
python pico_ota_check.py --adb
# Or specify a device serial number when multiple devices are connected:
python pico_ota_check.py --adb -s <SERIAL>
```

### 4. Query other PICO headsets

```bash
python pico_ota_check.py --device sparrow --verify
python pico_ota_check.py --device phoenix --country US
```

### 5. Print raw server JSON response

```bash
python pico_ota_check.py --json
```

## Command-Line Options

| Option | Description | Default |
| :--- | :--- | :--- |
| `--device` | Device codename preset (`swan`, `sparrow`, `phoenix`, `hawk`, `neo3`, `g3`, `g2_4k`) | `swan` |
| `--adb` | Read device properties from a connected ADB device | `False` |
| `-s`, `--serial` | Specific ADB device serial number | `None` |
| `--os-version` | Reported OS version string (e.g., `6.0.0`) | Preset baseline |
| `--rom-version` | Reported internal ROM version string | Preset baseline |
| `--buildtime` | Reported UTC build timestamp in seconds | `1700000000` |
| `--buildtype` | Build type (e.g., `user_ksa`, `user_sek`, `user_k`, `user`) | Preset default |
| `--model` | Device hardware model (e.g., `B3110`) | Preset default |
| `--udid` | Device serial number / UDID | `0000000000000000` |
| `--did` | Device DID (optional) | `""` |
| `--country` | Country / region code (e.g., `CN`, `US`, `DE`, `JP`) | `CN` |
| `--bc-flag` | Edition flag: `1` = Enterprise (ToB), `2` = Consumer (ToC) | `2` |
| `--flag` | Package type: `1` = Full OTA package, `0` = Default / Incremental | `1` |
| `--base-url` | OTA server base URL | `https://iot.smartisan.com` |
| `--verify` | Check returned URLs with an HTTP `HEAD` request | `False` |
| `--json` | Output raw JSON response from the OTA server | `False` |

## Protocol & Filename Notes

- **OTA Package Filename Format**:
  ```text
  <os_version>-<YYYYMMDDHHmm>-<channel>-<type>-<codename>-b<build_number>-<md5_prefix_10>.zip
  ```
  For example:
  `6.3.1-202612040221-RELEASE-user-swan-b19307-8776509601.zip`
  Here, `8776509601` corresponds to the first 10 hex characters (5 bytes) of the `.zip` archive's MD5 digest.
- **Request Signing**:
  Requests to `POST /open/v3/ota/check` are authenticated via the `X-Signature` header (`<access_key>:<base64(HMAC-SHA256(secret_key, "POST\n\n" + md5(body) + "\n"))>`).

## Disclaimer

This project is intended for educational, security research, and official firmware backup/archival purposes only. All firmware packages and trademarks belong to PICO / ByteDance.
