//go:build !windows

package core

// catpaw_local_other.go — 妙手本地凭据（非 Windows 平台不支持：凭据文件与
// MachineGuid 注册表均为 Windows 专属）。

import "errors"

func catpawLocalToken() (token, detail string, err error) {
	return "", "", errors.New("妙手本地导入仅支持 Windows")
}
