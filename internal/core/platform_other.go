//go:build !windows

package core

import (
	"errors"
	"os/exec"
)

// openBrowser 非 Windows 平台（开发调试用）。
func openBrowser(target string) error {
	cands := []string{"xdg-open", "open"}
	for _, c := range cands {
		if p, err := exec.LookPath(c); err == nil {
			return exec.Command(p, target).Start()
		}
	}
	return errors.New("本平台无可用浏览器启动器")
}

// setRunAtLogin 非 Windows 不支持（静默成功，UI 仅 Windows 展示）。
func setRunAtLogin(bool) error { return nil }
