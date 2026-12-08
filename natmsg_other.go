//go:build !windows

package main

import (
	"errors"
	"fmt"
	"os/exec"
)

// messageBox 非 Windows 平台（开发调试）输出到控制台。
func messageBox(title, text string) {
	fmt.Printf("=== %s ===\n%s\n", title, text)
}

// openBrowserCmd 非 Windows 平台（开发调试）。
func openBrowserCmd(target string) error {
	for _, c := range []string{"xdg-open", "open"} {
		if p, err := exec.LookPath(c); err == nil {
			return exec.Command(p, target).Start()
		}
	}
	return errors.New("无可用打开方式")
}
