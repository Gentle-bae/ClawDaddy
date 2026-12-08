//go:build !windows

package main

// 非 Windows 开发环境占位：内嵌登录窗口依赖 WebView2，仅 Windows 提供。

import "clawdaddy/internal/core"

type winLoginLauncher struct{}

func (l *winLoginLauncher) Launch(spec core.EmbeddedLoginSpec, forceFresh bool, onEvent func(stage, msg string), onCapture func(core.EmbeddedLoginCapture) bool) {
	onEvent("error", "内嵌登录窗口仅支持 Windows")
}

func (l *winLoginLauncher) Cancel() {}
