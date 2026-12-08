//go:build windows

package main

// ─── 窗口标题栏 / 任务栏图标（规范 UI-01） ───
//
// exe 资源由 build/winres.json 注入（RT_GROUP_ICON "APP"）。
// WebView2 创建的 HWND 默认使用窗口类默认图标 → 运行时用 LoadImage 从自身
// 模块加载资源图标，SendMessage(WM_SETICON) 设置大/小两种规格：
//   - ICON_BIG  → 任务栏 + Alt+Tab
//   - ICON_SMALL → 标题栏左上角

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	imageIcon     = 1    // IMAGE_ICON
	lrDefaultSize = 0x40 // 系统默认图标尺寸
	wmSetIcon     = 0x0080
	iconSmall     = 0
	iconBig       = 1
)

var (
	user32              = windows.NewLazySystemDLL("user32.dll")
	procLoadImage       = user32.NewProc("LoadImageW")
	procSendMessageW    = user32.NewProc("SendMessageW")
	kernel32            = windows.NewLazySystemDLL("kernel32.dll")
	procGetModuleHandle = kernel32.NewProc("GetModuleHandleW")
)

// setWindowIcon 给指定 HWND 设置应用图标（安全：全部调用失败静默跳过，不影响窗口）。
func setWindowIcon(hwnd unsafe.Pointer) {
	if hwnd == nil {
		return
	}
	hwndVal := uintptr(hwnd)
	hInst, _, _ := procGetModuleHandle.Call(0)
	if hInst == 0 {
		return
	}
	namePtr, err := syscall.UTF16PtrFromString("APP")
	if err != nil {
		return
	}
	// 大图标（任务栏/Alt+Tab）
	hBig, _, _ := procLoadImage.Call(hInst, uintptr(unsafe.Pointer(namePtr)), imageIcon, 0, 0, lrDefaultSize)
	if hBig != 0 {
		_, _, _ = procSendMessageW.Call(hwndVal, wmSetIcon, iconBig, hBig)
	}
	// 小图标（标题栏）
	smallPtr, err := syscall.UTF16PtrFromString("APP")
	if err != nil {
		return
	}
	hSmall, _, _ := procLoadImage.Call(hInst, uintptr(unsafe.Pointer(smallPtr)), imageIcon, 16, 16, 0)
	if hSmall != 0 {
		_, _, _ = procSendMessageW.Call(hwndVal, wmSetIcon, iconSmall, hSmall)
	}
}
