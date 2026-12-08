//go:build windows

package core

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows/registry"
)

// openBrowser ShellExecuteW 打开系统默认浏览器。
func openBrowser(target string) error {
	if target == "" {
		return errors.New("URL 为空")
	}
	shell32 := syscall.NewLazyDLL("shell32.dll")
	proc := shell32.NewProc("ShellExecuteW")
	op, _ := syscall.UTF16PtrFromString("open")
	arg, _ := syscall.UTF16PtrFromString(target)
	r1, _, errCode := proc.Call(0, uintptr(unsafe.Pointer(op)), uintptr(unsafe.Pointer(arg)), 0, 0, 1 /*SW_SHOWNORMAL*/)
	if r1 <= 32 {
		return fmt.Errorf("ShellExecute 失败（%d %v）", r1, errCode)
	}
	return nil
}

// setRunAtLogin 开机自启：HKCU\...\Run 注册表键。
func setRunAtLogin(on bool) error {
	const runKey = `Software\Microsoft\Windows\CurrentVersion\Run`
	k, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if !on {
		if err := k.DeleteValue("ClawDaddy"); err != nil && !errors.Is(err, registry.ErrNotExist) {
			return err
		}
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return k.SetStringValue("ClawDaddy", `"`+exe+`"`)
}
