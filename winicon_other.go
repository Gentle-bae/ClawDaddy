//go:build !windows

package main

import "unsafe"

// setWindowIcon 非 Windows 平台无 win32 资源图标（保持空实现）。
func setWindowIcon(hwnd unsafe.Pointer) {}
