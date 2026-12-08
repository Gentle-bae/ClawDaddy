//go:build !windows

package store

import "errors"

// 非 Windows 平台无 DPAPI（开发/测试环境直接报错并走 localBox）。
func newDPAPIBox() (SecretBox, error) {
	return nil, errors.New("DPAPI 仅在 Windows 上可用")
}
