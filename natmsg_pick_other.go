//go:build !windows

package main

// 非 Windows 开发调试占位：原生对话框不可用（正式 exe 只发 Windows）。

func pickFolder(title string) string { return "" }

func pickFile(title, filter string) string { return "" }
