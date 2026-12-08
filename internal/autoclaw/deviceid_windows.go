//go:build windows

package autoclaw

import (
	"crypto/sha256"
	"encoding/hex"

	"golang.org/x/sys/windows/registry"
)

// MachineGuid 读 Windows MachineGuid（与 CreditDaddy 同源口径；读不到回空串）。
func MachineGuid() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, err := k.GetStringValue("MachineGuid")
	if err != nil {
		return ""
	}
	return v
}

// DeriveDeviceID 派生一个稳定的新 device_id（64 hex）。
// 同机器 + 同 seed 恒得同一值；首次生成后必须落库复用（账号 DeviceID 字段），
// 服务端按 JWT 的 device_id 对账设备，频繁换机器会被挤掉会话。
func DeriveDeviceID(seed string) string {
	guid := MachineGuid()
	if guid == "" {
		guid = "unknown-machine"
	}
	value := seed
	if value == "" {
		value = randomHex16()
	}
	h := sha256.Sum256([]byte(`{"ns":"autoclaw.cd-device","version":1,"machine":"` + guid + `","value":"` + value + `"}`))
	return hex.EncodeToString(h[:])
}

// NewDeviceID 随机一次性 device_id。
func NewDeviceID() string {
	return DeriveDeviceID("")
}
