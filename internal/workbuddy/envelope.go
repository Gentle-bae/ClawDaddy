package workbuddy

// ─── WorkBuddy 5.6+ $wbEncrypted 信封加解密（workbuddyLocal.js 对齐） ───
//
// 信封：{$wbEncrypted:1, envelope: base64(JSON{suite,keyId,nonce,authTag,ciphertext})}
// 密钥：由官方客户端原生绑定提取的 atRestSecretKey 字符串 SHA256 派生（32B）。
// AAD 组帧：WB-AAD\0 | 0x01 | len("WBEV1")+"WBEV1" | len("sym-v1")+"sym-v1" |
//           u32(suite) | len(keyId)+keyId | 0x02 | 0x00 | 0x00

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
)

// EncEnvelope 密文信封标记（JSON 里的 $wbEncrypted 对象）。
type EncEnvelope struct {
	Marker   int    `json:"$wbEncrypted"`
	Envelope string `json:"envelope"`
}

// IsEncrypted 判断任意 JSON 值是否为 $wbEncrypted 信封。
func IsEncrypted(v any) bool {
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	markerOK := false
	switch t := m["$wbEncrypted"].(type) {
	case float64:
		markerOK = t == 1
	case int:
		markerOK = t == 1
	case int64:
		markerOK = t == 1
	case json.Number:
		markerOK = t.String() == "1"
	}
	if !markerOK {
		return false
	}
	env, ok := m["envelope"].(string)
	return ok && env != ""
}

type envBody struct {
	Suite      int    `json:"suite,omitempty"`
	KeyID      string `json:"keyId,omitempty"`
	Nonce      string `json:"nonce"`
	AuthTag    string `json:"authTag"`
	Ciphertext string `json:"ciphertext"`
}

func buildAAD(env *envBody) []byte {
	lp := func(s string) []byte {
		b := []byte(s)
		out := make([]byte, 4, 4+len(b))
		binary.BigEndian.PutUint32(out, uint32(len(b)))
		return append(out, b...)
	}
	u32 := func(n int) []byte {
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, uint32(n))
		return b
	}
	suite := env.Suite
	if suite == 0 {
		suite = 1
	}
	aad := []byte("WB-AAD\x00")
	aad = append(aad, 0x01)
	aad = append(aad, lp("WBEV1")...)
	aad = append(aad, lp("sym-v1")...)
	aad = append(aad, u32(suite)...)
	aad = append(aad, lp(env.KeyID)...)
	aad = append(aad, 0x02, 0x00, 0x00)
	return aad
}

// MasterKey 把 atRestSecretKey 字符串派生为 32B AES 密钥。
func MasterKey(secret string) []byte {
	h := sha256.Sum256([]byte(secret))
	return h[:]
}

// OpenEnvelope 解密信封，返回明文字符串。
func OpenEnvelope(enc map[string]any, key []byte) (string, error) {
	envB64, _ := enc["envelope"].(string)
	if envB64 == "" {
		return "", errors.New("信封为空")
	}
	raw, err := base64.StdEncoding.DecodeString(envB64)
	if err != nil {
		return "", fmt.Errorf("envelope base64 解码失败: %w", err)
	}
	var env envBody
	if err := json.Unmarshal(raw, &env); err != nil {
		return "", fmt.Errorf("envelope JSON 解析失败: %w", err)
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		return "", fmt.Errorf("nonce 解码失败: %w", err)
	}
	tag, err := base64.StdEncoding.DecodeString(env.AuthTag)
	if err != nil {
		return "", fmt.Errorf("authTag 解码失败: %w", err)
	}
	ct, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return "", fmt.Errorf("ciphertext 解码失败: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	plain, err := gcm.Open(nil, nonce, append(ct, tag...), buildAAD(&env))
	if err != nil {
		return "", fmt.Errorf("信封解密失败（密钥不匹配或数据损坏）")
	}
	return string(plain), nil
}

// SealEnvelope 用信封格式加密明文（切换账号写回加密模板时用）。
func SealEnvelope(plaintext string, key []byte, template *envBody) (map[string]any, error) {
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	env := &envBody{Suite: 1, KeyID: "", Nonce: base64.StdEncoding.EncodeToString(nonce)}
	if template != nil {
		env.Suite = template.Suite
		env.KeyID = template.KeyID
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	out := gcm.Seal(nil, nonce, []byte(plaintext), buildAAD(env))
	tag := out[len(out)-16:]
	ct := out[:len(out)-16]
	body, err := json.Marshal(map[string]any{
		"suite":      env.Suite,
		"keyId":      env.KeyID,
		"nonce":      env.Nonce,
		"authTag":    base64.StdEncoding.EncodeToString(tag),
		"ciphertext": base64.StdEncoding.EncodeToString(ct),
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"$wbEncrypted": 1,
		"envelope":     base64.StdEncoding.EncodeToString(body),
	}, nil
}

// DecryptSessionDeep 深度遍历 JSON，解出全部 $wbEncrypted 信封（key 不可用时保留原信封）。
func DecryptSessionDeep(node any, key []byte) any {
	switch v := node.(type) {
	case map[string]any:
		for k, val := range v {
			if IsEncrypted(val) {
				if m, ok := val.(map[string]any); ok {
					if plain, err := OpenEnvelope(m, key); err == nil {
						// 明文多为 JSON 字符串：能解析成对象就还原成对象
						var parsed any
						if json.Unmarshal([]byte(plain), &parsed) == nil {
							v[k] = parsed
						} else {
							v[k] = plain
						}
						continue
					}
				}
				// 解密失败：递归处理其余字段（保留原信封）
				DecryptSessionDeep(val, key)
			} else {
				v[k] = DecryptSessionDeep(val, key)
			}
		}
		return v
	case []any:
		for i, item := range v {
			v[i] = DecryptSessionDeep(item, key)
		}
		return v
	default:
		return node
	}
}
