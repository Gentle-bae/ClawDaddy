package autoclaw

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
)

// ─── Electron safeStorage / Chromium os_crypt 解密 ───
//
// AutoClaw 桌面端凭据有三种实测形态，全部要认：
//
//	A. 裸 safeStorage blob（2.x 的 *.enc 文件）：
//	     文件字节 = "v10" + DPAPI blob（Electron Windows 后端 = CryptProtectData 直出）。
//	     解法：剥 "v10" 前缀 → DPAPI CryptUnprotectData。
//	B. Chrome 风格 AES-GCM（1.x auth.json 的 enc: 字段）：
//	     "enc:" 前缀 → base64 解码 → "v10" + nonce(12) + ciphertext + tag(16)；
//	     密钥来自同目录 Local State 的 os_crypt.encrypted_key（base64，前 5 字节
//	     "DPAPI"，剥掉后 DPAPI 解出 32 字节 AES key）。
//	C. 已是明文 JSON / 裸 JWT（部分版本或导出文件）：直接解析。
//
// 关键坑：绝不能把 "v10" 当密文的一部分送进 DPAPI —— 必须先剥前缀，否则必失败。

var (
	// ErrDPAPIUnavailable 当前平台无 DPAPI（非 Windows 测试环境）。
	ErrDPAPIUnavailable = errors.New("DPAPI 仅在 Windows 上可用")
	ErrBadBlob          = errors.New("safeStorage 密文格式无法识别")
)

// Unprotector DPAPI 能力接口（Windows 由 CryptUnprotectData 实现；测试可注入假实现）。
type Unprotector interface {
	Unprotect(data []byte) ([]byte, error)
}

// PrefixV10 是 Electron safeStorage / Chromium os_crypt 的 Windows 前缀。
var PrefixV10 = []byte("v10")

// StripV10Prefix 剥掉 "v10" 前缀（大小写敏感，官方实现即小写）。
// 不是 v10 开头时返回原数据与 false。
func StripV10Prefix(blob []byte) ([]byte, bool) {
	if len(blob) > 3 && bytes.Equal(blob[:3], PrefixV10) {
		return blob[3:], true
	}
	return blob, false
}

// localStateKey 从 <dir>/Local State 提取 os_crypt.encrypted_key 并 DPAPI 解密出 AES key。
func localStateKey(dir string, up Unprotector) ([]byte, error) {
	if dir == "" || up == nil {
		return nil, ErrBadBlob
	}
	raw, err := readFileShared(dir, "Local State")
	if err != nil {
		return nil, err
	}
	var ls struct {
		OsCrypt struct {
			EncryptedKey string `json:"encrypted_key"`
		} `json:"os_crypt"`
	}
	if err := json.Unmarshal(raw, &ls); err != nil {
		return nil, err
	}
	if ls.OsCrypt.EncryptedKey == "" {
		return nil, ErrBadBlob
	}
	key, err := base64.StdEncoding.DecodeString(ls.OsCrypt.EncryptedKey)
	if err != nil {
		return nil, err
	}
	if len(key) > 5 && string(key[:5]) == "DPAPI" {
		key = key[5:]
	}
	plain, err := up.Unprotect(key)
	if err != nil {
		return nil, err
	}
	if len(plain) != 32 {
		return nil, ErrBadBlob
	}
	return plain, nil
}

// decryptAESGCM Chrome 风格 AES-256-GCM：nonce(12) + ciphertext + tag(16)。
func decryptAESGCM(key, data []byte) ([]byte, error) {
	if len(key) != 32 || len(data) < 12+16 {
		return nil, ErrBadBlob
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, data[:12], data[12:], nil)
}

// DecryptSafeStorageBlob 解一个 safeStorage 密文 blob。
// 顺序：v10+DPAPI（Electron 主路径）→ v10+AES-GCM/Local State（Chrome 风格兜底）→ 明文兜底。
// localStateDir 提供 Local State 所在目录（B 路径需要；可空表示不做 B 兜底）。
func DecryptSafeStorageBlob(blob []byte, up Unprotector, localStateDir string) ([]byte, error) {
	if len(blob) == 0 {
		return nil, ErrBadBlob
	}
	body, hadPrefix := StripV10Prefix(blob)
	if hadPrefix {
		// A 路径：v10 + DPAPI
		if up != nil {
			if plain, err := up.Unprotect(body); err == nil {
				return plain, nil
			}
		}
		// B 路径：v10 + nonce + AES-GCM（Chrome 同前缀不同实现）
		if key, kerr := localStateKey(localStateDir, up); kerr == nil {
			if plain, err := decryptAESGCM(key, body); err == nil {
				return plain, nil
			}
		}
		return nil, ErrBadBlob
	}
	// 无 v10 前缀：可能是明文 JSON / JWT（C 形态）
	if looksPlaintext(blob) {
		return blob, nil
	}
	return nil, ErrBadBlob
}

// looksPlaintext 判断是否明文（JSON 开头或 JWT/可见 ASCII）。
func looksPlaintext(b []byte) bool {
	s := bytes.TrimSpace(b)
	if len(s) == 0 {
		return false
	}
	if s[0] == '{' || s[0] == '"' || s[0] == '[' {
		return true
	}
	if bytes.HasPrefix(s, []byte("eyJ")) || bytes.HasPrefix(s, []byte("Bearer ")) {
		return true
	}
	for _, c := range s {
		if c < 0x09 || (c > 0x0d && c < 0x20) {
			return false
		}
	}
	return true
}

// DecodeEncField 1.x auth.json 的 "enc:<base64>" 字段 → 原始 blob 字节。
func DecodeEncField(value string) ([]byte, error) {
	s := strings.TrimSpace(value)
	s = strings.TrimPrefix(s, "enc:")
	s = strings.TrimPrefix(s, "ENC:")
	if s == "" {
		return nil, ErrBadBlob
	}
	// 容错：允许 URL-safe base64
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(s)
}

// DecryptEncField 解 1.x auth.json 的 enc: 字段（等价 DecodeEncField + DecryptSafeStorageBlob）。
func DecryptEncField(value string, up Unprotector, dir string) ([]byte, error) {
	blob, err := DecodeEncField(value)
	if err != nil {
		return nil, err
	}
	return DecryptSafeStorageBlob(blob, up, dir)
}
