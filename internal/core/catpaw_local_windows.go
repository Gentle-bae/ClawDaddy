//go:build windows

package core

// catpaw_local_windows.go — 妙手本地凭据解密（Windows）。
//
// 文件：%APPDATA%\catpaw-moon\catx-credential.json → {"ssoTokenEnc": "..."}
// ssoTokenEnc = base64( IV(12B) ‖ GCM-Tag(16B) ‖ ciphertext )，AES-256-GCM
// key = SHA256( machineId + ":catpaw-desk-token-v2" )；
// machineId = HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid（REG_SZ，去空白小写）。

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// machineGuid 本机 MachineGuid（node-machine-id 同源）。
func machineGuid() (string, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return "", err
	}
	defer k.Close()
	v, _, err := k.GetStringValue("MachineGuid")
	if err != nil {
		return "", err
	}
	return strings.ToLower(strings.TrimSpace(v)), nil
}

// gcmOpenIVTag AES-256-GCM：payload = IV(12) ‖ tag(16) ‖ ct。
func gcmOpenIVTag(key, payload []byte) ([]byte, error) {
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

// catpawLocalToken 读妙手本地凭据并解密。
// 返回 (access_token, 来源说明, error)。
func catpawLocalToken() (token, detail string, err error) {
	appData := os.Getenv("APPDATA")
	if appData == "" {
		return "", "", errors.New("未找到妙手凭据（%APPDATA% 不可用）")
	}
	file := filepath.Join(appData, "catpaw-moon", "catx-credential.json")
	if env := os.Getenv("CATPAW_CREDENTIAL_FILE"); env != "" {
		file = env
	}
	data, rerr := os.ReadFile(file)
	if rerr != nil {
		return "", "", errors.New("未找到妙手凭据（未安装或未登录：catx-credential.json）")
	}
	var m struct {
		SsoTokenEnc string `json:"ssoTokenEnc"`
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return "", "", fmt.Errorf("catx-credential.json 解析失败：%v", err)
	}
	if m.SsoTokenEnc == "" {
		return "", "", errors.New("catx-credential.json 无 ssoTokenEnc")
	}
	mid, err := machineGuid()
	if err != nil {
		return "", "", fmt.Errorf("MachineGuid 读取失败：%v", err)
	}
	blob, err := base64.StdEncoding.DecodeString(strings.TrimSpace(m.SsoTokenEnc))
	if err != nil {
		// 兼容 url-safe
		if b2, e2 := base64.RawURLEncoding.DecodeString(strings.TrimSpace(m.SsoTokenEnc)); e2 == nil {
			blob = b2
		} else {
			return "", "", fmt.Errorf("ssoTokenEnc base64 解码失败：%v", err)
		}
	}
	key := sha256.Sum256([]byte(mid + ":catpaw-desk-token-v2"))
	plain, err := gcmOpenIVTag(key[:], blob)
	if err != nil {
		return "", "", fmt.Errorf("ssoTokenEnc 解密失败：%v", err)
	}
	var cred struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(plain, &cred); err != nil {
		return "", "", fmt.Errorf("凭据明文解析失败：%v", err)
	}
	if cred.AccessToken == "" {
		return "", "", errors.New("凭据明文无 access_token")
	}
	return cred.AccessToken, file, nil
}
