//go:build !windows

package autoclaw

import (
	"crypto/sha256"
	"encoding/hex"
)

// MachineGuid 非 Windows 回空串（本工具桌面端面向 Windows）。
func MachineGuid() string { return "" }

// DeriveDeviceID 非 Windows 用随机值派生（测试用）。
func DeriveDeviceID(seed string) string {
	if seed == "" {
		return randomHex16()
	}
	h := sha256.Sum256([]byte(`{"ns":"autoclaw.cd-device","version":1,"machine":"test","value":"` + seed + `"}`))
	return hex.EncodeToString(h[:])
}

// NewDeviceID 随机一次性 device_id。
func NewDeviceID() string { return randomHex16() }
