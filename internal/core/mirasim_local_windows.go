//go:build windows

package core

// mirasim_local_windows.go — Mirasim 本地凭据解密（Windows）。
//
// 文件：~/.mirasim/setting.json → auth: {token, refreshToken, userId, name, exp}
// auth 值可明文或 "mrs1:<b64(IV(12)‖tag(16)‖ct)>"（AES-256-GCM，key = 32 字节 master key）。
// master key 获取顺序（照抄 mirasimLocal.js）：
//  1. ~/.mirasim/secret.key：base64(DPAPI blob) → Unprotect → UTF-16LE → 64 hex → 32 字节
//  2. %APPDATA%\@mirasim\desktop\secret-key.enc（Electron safeStorage：
//     "v10" + nonce(12) + AES-256-GCM(ct+tag)；AES key = Local State os_crypt.encrypted_key
//     剥 "DPAPI" 前缀 → DPAPI Unprotect；明文 64 hex）
//  3. 环境变量 MIRASIM_SECRET_KEY / MIRASIM_APP_SECRET_KEY（64 hex）

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// mirasimHome ~/.mirasim。
func mirasimHome() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".mirasim")
}

// dpapiUnprotect DPAPI CurrentUser（同 store/crypto_windows.go 模式）。
func dpapiUnprotect(blob []byte) ([]byte, error) {
	if len(blob) == 0 {
		return nil, errors.New("空 blob")
	}
	in := windows.DataBlob{Size: uint32(len(blob)), Data: &blob[0]}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, nil, 0, nil, 0, &out); err != nil {
		return nil, errors.New("DPAPI 解密失败（须同一 Windows 用户）")
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	buf := make([]byte, out.Size)
	copy(buf, unsafe.Slice(out.Data, out.Size))
	return buf, nil
}

// electronSafeStorageKey Local State → os_crypt.encrypted_key → DPAPI。
func electronSafeStorageKey(localStatePath string) ([]byte, error) {
	data, err := os.ReadFile(localStatePath)
	if err != nil {
		return nil, err
	}
	var m struct {
		OsCrypt struct {
			EncryptedKey string `json:"encrypted_key"`
		} `json:"os_crypt"`
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	keyB64 := m.OsCrypt.EncryptedKey
	if keyB64 == "" {
		return nil, errors.New("Local State 无 encrypted_key")
	}
	raw, err := base64.StdEncoding.DecodeString(keyB64)
	if err != nil {
		return nil, err
	}
	if len(raw) > 5 && string(raw[:5]) == "DPAPI" {
		raw = raw[5:]
	}
	return dpapiUnprotect(raw)
}

// safeStorageDecrypt v10 + nonce(12) + GCM(ct+tag)。
func safeStorageDecrypt(aesKey, blob []byte) ([]byte, error) {
	if len(blob) < 3+12+16 || string(blob[:3]) != "v10" {
		return nil, errors.New("secret-key.enc 不是 safeStorage v10 格式")
	}
	nonce := blob[3:15]
	ct := blob[15:]
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ct, nil)
}

// mirasimMasterKey 三链获取 master key（32 字节）。
func mirasimMasterKey() ([]byte, string, error) {
	// ① secret.key
	sk := filepath.Join(mirasimHome(), "secret.key")
	if data, err := os.ReadFile(sk); err == nil {
		if blob, derr := b64DecodeStd(string(data)); derr == nil {
			if plain, perr := dpapiUnprotect(blob); perr == nil {
				if s, serr := utf16leString(plain); serr == nil {
					if k, kerr := hex.DecodeString(strings.TrimSpace(s)); kerr == nil && len(k) == 32 {
						return k, sk, nil
					}
				}
			}
		}
	}
	// ② safeStorage
	appData := os.Getenv("APPDATA")
	if appData != "" {
		dir := filepath.Join(appData, "@mirasim", "desktop")
		enc := filepath.Join(dir, "secret-key.enc")
		if blob, err := os.ReadFile(enc); err == nil {
			if aesKey, kerr := electronSafeStorageKey(filepath.Join(dir, "Local State")); kerr == nil {
				if plain, derr := safeStorageDecrypt(aesKey, blob); derr == nil {
					txt := strings.TrimSpace(string(plain))
					if k, kerr := hex.DecodeString(txt); kerr == nil && len(k) == 32 {
						return k, enc, nil
					}
				}
			}
		}
	}
	// ③ 环境变量
	for _, env := range []string{"MIRASIM_SECRET_KEY", "MIRASIM_APP_SECRET_KEY"} {
		if v := strings.TrimSpace(os.Getenv(env)); len(v) == 64 {
			if k, err := hex.DecodeString(v); err == nil && len(k) == 32 {
				return k, env, nil
			}
		}
	}
	return nil, "", errors.New("Mirasim master key 获取失败（secret.key / safeStorage / 环境变量均不可用）")
}

// utf16leString UTF-16LE 字节 → 字符串。
func utf16leString(b []byte) (string, error) {
	u16 := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u16 = append(u16, uint16(b[i])|uint16(b[i+1])<<8)
	}
	return string(utf16.Decode(u16)), nil
}

// mrs1Decrypt "mrs1:<b64(IV‖tag‖ct)>"。
func mrs1Decrypt(key []byte, v string) (string, error) {
	if !strings.HasPrefix(v, "mrs1:") {
		return v, nil
	}
	payload, err := b64DecodeStd(strings.TrimPrefix(v, "mrs1:"))
	if err != nil {
		return "", err
	}
	plain, err := gcmOpenIVTag(key, payload)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// mirasimLocalCreds 读本机 Mirasim 会话（core 侧使用）。
func mirasimLocalCreds() (token, refresh, uid, name string, exp int64, detail string, err error) {
	setting := filepath.Join(mirasimHome(), "setting.json")
	data, rerr := os.ReadFile(setting)
	if rerr != nil {
		return "", "", "", "", 0, "", errors.New("未找到 Mirasim 凭据（未安装或未登录：~/.mirasim/setting.json）")
	}
	var m struct {
		Auth map[string]any `json:"auth"`
	}
	if json.Unmarshal(data, &m) != nil || m.Auth == nil {
		return "", "", "", "", 0, "", errors.New("setting.json 无 auth 节")
	}
	dec := func(k string) string {
		v, _ := m.Auth[k].(string)
		if v == "" {
			return ""
		}
		if strings.HasPrefix(v, "mrs1:") {
			key, _, kerr := mirasimMasterKey()
			if kerr != nil {
				return ""
			}
			p, derr := mrs1Decrypt(key, v)
			if derr != nil {
				return ""
			}
			return p
		}
		return v
	}
	token = dec("token")
	refresh = dec("refreshToken")
	uid, _ = m.Auth["userId"].(string)
	name, _ = m.Auth["name"].(string)
	if f, ok := m.Auth["exp"].(float64); ok {
		exp = int64(f)
	}
	if token == "" {
		return "", "", "", "", 0, "", errors.New("Mirasim 会话解密失败（master key 不匹配或未登录）")
	}
	return token, refresh, uid, name, exp, setting, nil
}
