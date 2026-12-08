package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"runtime"
	"strings"
)

// SecretBox 对称加解密接口。Windows 用 DPAPI（按用户密钥，无需管理口令），
// 其他平台用本地密钥文件 + AES-256-GCM（仅开发/测试用；产物目标为 Windows）。
type SecretBox interface {
	Seal(plain []byte) ([]byte, error)
	Open(sealed []byte) ([]byte, error)
	Name() string
}

const (
	prefixDPAPI = "dpapi:v1:"
	prefixLocal = "local:v1:"
)

// ErrBadCipher 密文损坏/无法解密。
var ErrBadCipher = errors.New("本地密文无法解密（可能来自其他用户或已损坏）")

// NewSecretBox 按平台选择实现。
func NewSecretBox() (SecretBox, error) {
	if runtime.GOOS == "windows" {
		return newDPAPIBox()
	}
	return newLocalBox(DataDir())
}

// SealText 加密为带前缀的文本（可直接落 JSON）。
func SealText(sb SecretBox, plain string) (string, error) {
	if plain == "" || sb == nil {
		return "", nil
	}
	sealed, err := sb.Seal([]byte(plain))
	if err != nil {
		return "", err
	}
	if sb.Name() == "dpapi" {
		return prefixDPAPI + hexEncode(sealed), nil
	}
	return prefixLocal + hexEncode(sealed), nil
}

// OpenText 解密带前缀文本；空串原样返回；失败返回 ErrBadCipher。
func OpenText(sb SecretBox, sealed string) (string, error) {
	if sealed == "" {
		return "", nil
	}
	var raw []byte
	var err error
	switch {
	case strings.HasPrefix(sealed, prefixDPAPI):
		raw, err = hexDecode(sealed[len(prefixDPAPI):])
	case strings.HasPrefix(sealed, prefixLocal):
		raw, err = hexDecode(sealed[len(prefixLocal):])
	default:
		return sealed, nil // 明文（旧数据）原样返回
	}
	if err != nil {
		return "", ErrBadCipher
	}
	if sb == nil {
		return "", ErrBadCipher
	}
	plain, err := sb.Open(raw)
	if err != nil {
		return "", ErrBadCipher
	}
	return string(plain), nil
}

// MaskToken 脱敏展示（对齐 CreditDaddy maskToken）。
func MaskToken(tok string) string {
	t := strings.TrimSpace(tok)
	if t == "" {
		return ""
	}
	if len(t) < 12 {
		return "***"
	}
	return t[:6] + "..." + t[len(t)-4:]
}

// MaskPhone 手机号掩码（138****1234；已是掩码形态则原样返回）。
func MaskPhone(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if strings.Contains(p, "*") {
		return p
	}
	digits := make([]rune, 0, len(p))
	for _, r := range p {
		if r >= '0' && r <= '9' {
			digits = append(digits, r)
		}
	}
	if len(digits) < 7 {
		return p
	}
	head := string(digits[:3])
	tail := string(digits[len(digits)-4:])
	return head + "****" + tail
}

// ─── 平台实现 ───

func cryptoRead(b []byte) (int, error) { return rand.Read(b) }

func hexEncode(b []byte) string { return hex.EncodeToString(b) }

func hexDecode(s string) ([]byte, error) { return hex.DecodeString(s) }

// ─── 本地密钥实现（非 Windows / 测试） ───

type localBox struct{ key []byte }

func newLocalBox(dir string) (*localBox, error) {
	if dir == "" {
		dir = DataDir()
	}
	keyFile := dir + "/secret.key"
	if data, err := os.ReadFile(keyFile); err == nil && len(data) == 32 {
		return &localBox{key: data}, nil
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyFile, key, 0o600); err != nil {
		return nil, err
	}
	return &localBox{key: key}, nil
}

func (l *localBox) Seal(plain []byte) ([]byte, error) { return aesGCM(l.key, plain) }
func (l *localBox) Open(sealed []byte) ([]byte, error) {
	return aesGCMOpen(l.key, sealed)
}
func (l *localBox) Name() string { return "local" }

func aesGCM(key, plain []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plain, nil), nil
}

func aesGCMOpen(key, sealed []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(sealed) < gcm.NonceSize() {
		return nil, ErrBadCipher
	}
	plain, err := gcm.Open(nil, sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():], nil)
	if err != nil {
		return nil, ErrBadCipher
	}
	return plain, nil
}

// DeriveKey 供测试共用：SHA256(secret)。
func DeriveKey(secret string) []byte {
	h := sha256.Sum256([]byte(secret))
	return h[:]
}
