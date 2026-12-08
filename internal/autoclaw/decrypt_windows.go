//go:build windows

package autoclaw

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// dpapiUnprotector Windows DPAPI（CryptUnprotectData，按当前用户密钥）。
type dpapiUnprotector struct{}

// DPAPIUnprotector 返回 Windows DPAPI 实现。
func DPAPIUnprotector() Unprotector { return dpapiUnprotector{} }

func (dpapiUnprotector) Unprotect(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, ErrBadBlob
	}
	in := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, nil, 0, nil, 0, &out); err != nil {
		return nil, ErrBadBlob
	}
	defer func() {
		if out.Data != nil {
			_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
		}
	}()
	buf := make([]byte, out.Size)
	copy(buf, unsafe.Slice(out.Data, out.Size))
	return buf, nil
}
