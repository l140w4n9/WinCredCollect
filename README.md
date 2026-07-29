# WinCredCollect

Windows credential collection CLI for **authorized security research only**.

Combines browser extraction aligned with [HackBrowserData](https://github.com/moonD4rk/HackBrowserData) (Chromium v10/v20, Firefox NSS, ABE injection), third-party app credentials from GodInfo/Pillager (WinSCP, FileZilla, Navicat, DBeaver, and more), and WiFi profile keys via `netsh`.

---

## Quick Start

```bat
WinCredCollect.exe all --out C:\temp\creds --zip
```

---

## Requirements

- **Windows x64**
- **.NET Framework 4.8** 

No NuGet packages, no native SQLite DLL. Built entirely against the Framework GAC.

---

## Build

```bat
REM 1. C# (produces bin\Release\net48\WinCredCollect.exe)
dotnet build src\WinCredCollect\WinCredCollect.csproj -c Release

REM 2. Native ABE payload (Chrome 127+ App-Bound Encryption)
build-payload.bat
```

Step 2 requires [Zig](https://ziglang.org/) installed at `tools\zig\zig.exe`. Skip it to disable reflective injection; v20 keys will fall back to DPAPI (less reliable, needs elevation).

The output is a single-file executable with only one embedded resource (ABE payload, ~22 KB). Copy `bin\Release\net48\WinCredCollect.exe` to the target host and run.

---

## Usage

| Command | Description |
|---------|-------------|
| `all` | Run every registered module |
| `browser` | Chromium + Firefox credentials |
| `apps` | Third-party application credentials |
| `wifi` | WLAN profiles via `netsh wlan` |
| `list` | Show available modules and detection status |

**Options:** `--out <dir>` · `--format json|csv` · `--zip` · `--name <a,b>` · `--category <a,b>` · `-v / --verbose`

### Examples

```bat
WinCredCollect.exe all --out C:\temp\creds --zip --verbose

WinCredCollect.exe browser --name chrome,edge,brave --category password,cookie

WinCredCollect.exe apps --name winscp,dbeaver,heidisql,mobaxterm

WinCredCollect.exe wifi --out C:\temp\wifi --format csv

WinCredCollect.exe list
```

### Output

Per module: one JSON (or CSV) file named `{module}.json`. With `--zip`, all results are packed into a timestamped archive.

---

## Supported Modules

### Browsers (26 total)

| Engine | Key | Browser |
|--------|-----|---------|
| Chromium (v10/v20) | `chrome` | Google Chrome |
| | `edge` | Microsoft Edge |
| | `chromium` | Chromium |
| | `chrome-beta` | Chrome Beta |
| | `brave` | Brave |
| | `opera` / `opera-gx` | Opera / Opera GX |
| | `vivaldi` | Vivaldi |
| | `coccoc` | CocCoc |
| | `yandex` | Yandex |
| | `360x` / `360` | 360Chrome variants |
| | `qq` / `dc` / `sogou` | QQBrowser / DC / Sogou |
| | `arc` / `duckduckgo` | Arc / DuckDuckGo |
| | `torch` / `centbrowser` / `7star` / `iridium` / `lenovo` / `chrome-sxs` | Various Chromium forks |
| Firefox (NSS) | `firefox` | Mozilla Firefox |

**Categories:** `password` · `cookie` · `bookmark` · `history`

### Applications

| Module | Application |
|--------|-------------|
| `winscp` | WinSCP (registry + INI) |
| `filezilla` | FileZilla (XML) |
| `navicat` | Navicat (registry) |
| `dbeaver` | DBeaver (AES-CBC JSON) |
| `heidisql` | HeidiSQL (registry, XOR decode) |
| `mobaxterm` | MobaXterm (INI, DPAPI) |
| `sqlyog` | SQLyog (XML) |
| `securecrt` | SecureCRT/VanDyke (INI) |
| `xmanager` | Xmanager/Xshell (xsh/xfp) |
| `finalshell` | FinalShell (JSON) |
| `neteasecloudmusic` | NetEase CloudMusic |
| `vpn` | Windows VPN/RAS (rasphone.pbk) |
| `plsql` | PL/SQL Developer (INI) |
| `teamviewer` | TeamViewer (registry + memory + UI) |
| `todesk` | ToDesk (config + memory) |
| `sunlogin` | SunLogin (config + memory) |

### System

| Module | Source |
|--------|--------|
| `wifi` | WLAN profiles (netsh) |

---

## How It Works

### Chromium (v10)
DPAPI-decrypt the `encrypted_key` blob from `Local State`. Standard for pre-127 Chrome and most forks.

### Chromium (v20 — App-Bound Encryption)
1. **Primary path:** Reflective DLL injection into the suspended browser process. The native payload (`abe_extractor_amd64.bin`) calls the browser's COM elevation service (`IElevator`/`IElevator2`) via vtable dispatch.
2. **Fallback path:** SYSTEM + user double-step DPAPI with `SeDebugPrivilege` impersonation and AES-GCM unwrap.

### Firefox
Parses `key4.db` (NSS key derivation with empty master password), decrypts `logins.json`, reads `cookies.sqlite` and `places.sqlite`.

### Applications
Each app is an independent `IExtractor` implementation. Detection is filesystem/registry-based; extraction uses a combination of DPAPI, XOR, AES, or plaintext parsing specific to each vendor's storage format.

---

## Project Structure

```
WinCredCollect.sln
build-payload.bat
native/abe_extractor/         Reflective PE loader (C, zig-built)
src/WinCredCollect/
  Program.cs                  CLI entry point
  Core/                       IExtractor interface, Collector, Models
  Browser/                    Browser configs, Chromium + Firefox extractors
  Crypto/                     v10/v20 keys, AES-GCM (bcrypt), NSS, DPAPI
  Crypto/Abe/                 App-Bound Encryption injector + fallback
  Apps/                       Third-party app extractors
  IO/                         SQLite parser, file copy/lock bypass, output
  Native/                     BCrypt + ProcessMemory P/Invoke
  Wifi/                       netsh-based WiFi extraction
  Resources/                  Embedded ABE payload (optional)
```

---

## Disclaimer

Use **only** on systems you own or have explicit written authorization to assess. Unauthorized access to computer systems is illegal.
