@echo off
setlocal
set ZIG=%~dp0tools\zig\zig.exe
if not exist "%ZIG%" (
  echo zig not found at %ZIG%
  echo Download from https://ziglang.org/download/ and extract to tools\zig\
  exit /b 1
)
set OUT=%~dp0src\WinCredCollect\Resources
if not exist "%OUT%" mkdir "%OUT%"
pushd "%~dp0native\abe_extractor"
"%ZIG%" cc -target x86_64-windows-gnu -shared -s -O2 -fno-stack-protector -fno-builtin -I. abe_extractor.c com_iid.c bootstrap.c -o "%OUT%\abe_extractor_amd64.bin" -lole32 -loleaut32 -lcrypt32
if errorlevel 1 (
  popd
  exit /b 1
)
popd
REM zig may emit link side-products next to the payload — drop them
del /q "%OUT%\abe_extractor.lib" "%OUT%\abe_extractor.exp" 2>nul
del /q "%~dp0native\abe_extractor\*.obj" 2>nul
echo Built %OUT%\abe_extractor_amd64.bin
dir "%OUT%\abe_extractor_amd64.bin"
