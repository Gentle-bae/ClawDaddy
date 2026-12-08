//go:build !windows

package core

// mirasim_local_other.go — Mirasim 本地凭据（非 Windows：明文 auth 或环境变量 key 的 mrs1）。

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// gcmOpenIVTagNonWin AES-256-GCM：payload = IV(12) ‖ tag(16) ‖ ct（非 Windows 版）。
func gcmOpenIVTagNonWin(key, payload []byte) ([]byte, error) {
	if len(payload) < 12+16+1 {
		return nil, errors.New("密文长度不合法")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	iv := payload[:12]
	tag := payload[12:28]
	ct := payload[28:]
	return gcm.Open(nil, iv, append(ct, tag...), nil)
}

// mrs1DecryptNonWin "mrs1:<b64(IV‖tag‖ct)>"（非 Windows 版）。
func mrs1DecryptNonWindows(key []byte, v string) (string, error) {
	if !strings.HasPrefix(v, "mrs1:") {
		return v, nil
	}
	s := strings.TrimPrefix(v, "mrs1:")
	payload, err := b64DecodeStd(s)
	if err != nil {
		return "", err
	}
	plain, err := gcmOpenIVTagNonWin(key, payload)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// mirasimLocalCreds 非 Windows：只读明文 auth（mrs1 加密时回退环境变量 key）。
func mirasimLocalCreds() (token, refresh, uid, name string, exp int64, detail string, err error) {
	home, _ := os.UserHomeDir()
	setting := filepath.Join(home, ".mirasim", "setting.json")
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
			for _, env := range []string{"MIRASIM_SECRET_KEY", "MIRASIM_APP_SECRET_KEY"} {
				if kv, e := hex.DecodeString(strings.TrimSpace(os.Getenv(env))); e == nil && len(kv) == 32 {
					if p, derr := mrs1DecryptNonWindows(kv, v); derr == nil {
						return p
					}
				}
			}
			return ""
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
		return "", "", "", "", 0, "", errors.New("Mirasim 会话解密失败（mrs1 加密且无环境变量 key）")
	}
	return token, refresh, uid, name, exp, setting, nil
}
