//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

// messageBox 原生 MessageBoxW（WebView2 缺失等致命提示）。
func messageBox(title, text string) {
	user32 := syscall.NewLazyDLL("user32.dll")
	proc := user32.NewProc("MessageBoxW")
	t, _ := syscall.UTF16PtrFromString(title)
	m, _ := syscall.UTF16PtrFromString(text)
	proc.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), 0x40 /*MB_ICONINFORMATION*/)
}

// openBrowserCmd 打开 URL 或目录（ShellExecuteW）。
func openBrowserCmd(target string) error {
	shell32 := syscall.NewLazyDLL("shell32.dll")
	proc := shell32.NewProc("ShellExecuteW")
	op, _ := syscall.UTF16PtrFromString("open")
	arg, _ := syscall.UTF16PtrFromString(target)
	r1, _, _ := proc.Call(0, uintptr(unsafe.Pointer(op)), uintptr(unsafe.Pointer(arg)), 0, 0, 1)
	if r1 <= 32 {
		return syscall.EINVAL
	}
	return nil
}
