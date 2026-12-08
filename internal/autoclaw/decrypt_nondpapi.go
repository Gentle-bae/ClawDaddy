//go:build !windows

package autoclaw

// 非 Windows：DPAPI 不可用。真实解密只在 Windows 上发生；
// 测试通过注入自定义 Unprotector（假实现 + AES-GCM 路径）覆盖解密逻辑。

// DPAPIUnprotector 返回不可用的 DPAPI stub。
func DPAPIUnprotector() Unprotector { return nondpapi{} }

type nondpapi struct{}

func (nondpapi) Unprotect([]byte) ([]byte, error) { return nil, ErrDPAPIUnavailable }
