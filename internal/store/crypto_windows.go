//go:build windows

package store

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// DPAPI 实现：CryptProtectData / CryptUnprotectData。
// 与 Electron safeStorage（Windows 后端）同机制：按 Windows 用户密钥加密，
// 同用户进程可解密，无需管理口令；machine 上不可迁移。
// 谨慎起见不加额外 entropy（Electron 默认也无 entropy），保证与导入的第三方密文互操作无歧义。

type dpapiBox struct{}

func newDPAPIBox() (SecretBox, error) { return dpapiBox{}, nil }

func (dpapiBox) Name() string { return "dpapi" }

func (dpapiBox) Seal(plain []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, nil
	}
	in := windows.DataBlob{Size: uint32(len(plain)), Data: &plain[0]}
	desc, err := windows.UTF16PtrFromString("clawdaddy")
	if err != nil {
		desc = nil
	}
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, desc, nil, 0, nil, 0, &out); err != nil {
		return nil, err
	}
	defer localFree(out.Data)
	buf := make([]byte, out.Size)
	copy(buf, unsafe.Slice(out.Data, out.Size))
	return buf, nil
}

func (dpapiBox) Open(sealed []byte) ([]byte, error) {
	if len(sealed) == 0 {
		return nil, nil
	}
	in := windows.DataBlob{Size: uint32(len(sealed)), Data: &sealed[0]}
	var out windows.DataBlob
	var desc *uint16
	if err := windows.CryptUnprotectData(&in, &desc, nil, 0, nil, 0, &out); err != nil {
		return nil, ErrBadCipher
	}
	defer localFree(out.Data)
	buf := make([]byte, out.Size)
	copy(buf, unsafe.Slice(out.Data, out.Size))
	return buf, nil
}

func localFree(p *byte) {
	if p != nil {
		_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(p)))
	}
}
