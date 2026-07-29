# Parity checklist

Compare WinCredCollect against HackBrowserData (browsers) and GodInfo (apps) on the same host.

## Browsers (vs HackBrowserData)

| Check | Command | Notes |
|-------|---------|-------|
| Chrome v20 cookies/passwords | `WinCredCollect.exe browser --name chrome --category password,cookie` | Expect ABE log: `reflective injection` |
| Edge | `--name edge` | ABE Edge vtable slot |
| Firefox passwords | `--name firefox --category password` | NSS empty-master-password path |
| Browser list | `list` | Align keys with HBD `browser_windows.go` + GodInfo extras |

## Apps (vs GodInfo)

| Module | Presence via `list` | Notes |
|--------|---------------------|-------|
| winscp / filezilla / navicat / dbeaver | present when installed | WinSCP decrypt verified algorithm |
| heidisql / mobaxterm / securecrt / xmanager / finalshell | | |
| todesk / teamviewer / sunlogin / vpn / plsql | | GodInfo-aligned: TV memory+UI, ToDesk/SunLogin memory+config, VPN rasphone.pbk |
| wifi | always | netsh key=clear |

## Smoke results (dev machine)

- Chrome ABE injection: OK
- Chrome passwords: OK (200+)
- Chrome cookies via DuplicateHandle lock bypass: OK (3900+)
- Firefox history/bookmarks/cookies: OK; passwords depend on NSS empty-MP path
- WiFi: OK (69 profiles) + zip
- FileZilla / Navicat: OK
- DBeaver: may fail on some credential-config variants (padding)
- ABE payload: `src/WinCredCollect/Resources/abe_extractor_amd64.bin` (zig-built via `build-payload.bat`)
