# WinCredCollect

Windows credential collection CLI for **authorized security research only**.

Combines:

- **Browser extraction** aligned with [HackBrowserData](https://github.com/moonD4rk/HackBrowserData) (Chromium v10/v20, Firefox NSS, ABE injection path)
- **Third-party app credentials** aligned with GodInfo / Pillager (WinSCP, FileZilla, Navicat, DBeaver, …)
- **WiFi** profile keys via `netsh`

## Requirements

- Windows x64
- [.NET Framework 4.8](https://dotnet.microsoft.com/download/dotnet-framework/net48)

## Build

```bat
dotnet build src\WinCredCollect\WinCredCollect.csproj -c Release
```

产物为精简单文件（无 NuGet 依赖打包）：

- JSON：`System.Web.Extensions`（系统自带）
- SQLite：纯托管解析（Quasar/GodInfo `SQLiteHandler` 风格，无原生 DLL，Win7+）
- 仅嵌入 ABE 原生 payload（约 22KB）

直接复制 `bin\Release\net48\WinCredCollect.exe` 即可运行。

### Chrome ABE payload (optional but recommended)

Chrome 127+ App-Bound Encryption needs the native reflective payload (same design as HackBrowserData RFC-010).

```bat
REM Requires zig (https://ziglang.org/)
cd native\abe_extractor
zig cc -target x86_64-windows-gnu -shared -s -O2 -fno-stack-protector -fno-builtin -I. abe_extractor.c com_iid.c bootstrap.c -o ..\..\src\WinCredCollect\Resources\abe_extractor_amd64.bin -lole32 -loleaut32 -lcrypt32
```

Without the payload, v20 cookies/passwords fall back to SYSTEM+User double-step DPAPI (needs elevation; less reliable).

## Usage

```bat
WinCredCollect.exe all --out C:\temp\creds --zip
WinCredCollect.exe browser --name chrome,edge --category password,cookie
WinCredCollect.exe apps --name winscp,filezilla
WinCredCollect.exe wifi
WinCredCollect.exe list
```

## Disclaimer

Only use on systems you own or have explicit written authorization to assess. Unauthorized access to computer systems is illegal.
