@echo off
REM ClawDaddy v1.0.0 Windows 构建脚本（在源码根目录执行；需要 Go 1.22+ 与网络）
cd /d %~dp0..

REM 1. 生成资源（图标 + VERSIONINFO 1.0.0.0）
go run github.com/tc-hib/go-winres@latest make --in build/winres.json --arch amd64 --out rsrc
if exist rsrc_windows_amd64.syso_windows_amd64.syso (
  move /y rsrc_windows_amd64.syso_windows_amd64.syso rsrc_windows_amd64.syso >nul
  if exist rsrc_windows_amd64.syso_windows_386.syso del rsrc_windows_amd64.syso_windows_386.syso
)

REM 2. 编译（单文件 GUI exe，隐藏控制台）
go build -trimpath -buildvcs=false -ldflags "-s -w -H=windowsgui" -o ClawDaddy.exe .

REM 3. 测试
go test ./internal/...

echo Done: ClawDaddy.exe
