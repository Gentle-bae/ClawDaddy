package trae

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"testing"
)

// tcEncrypt 构造测试样本（与客户端加密方向一致，用于验证解密链路）。
func tcEncrypt(plain []byte, pepper []byte, _ [16]byte) string {
	h1 := sha512.Sum512([]byte("salt32bytes-0123456789abcdefOK!X"))
	hh := sha512.Sum512(append(h1[:], pepper...))
	block, _ := aes.NewCipher(hh[:16])
	// body = sha512(plain) || plain，整块 AES-128-CBC（IV = hh[16:32]）
	sum := sha512.Sum512(plain)
	full := append(append([]byte{}, sum[:]...), plain...)
	full = pkcs7Pad(full, aes.BlockSize)
	ct := make([]byte, len(full))
	cipher.NewCBCEncrypter(block, hh[16:32]).CryptBlocks(ct, full)
	out := append([]byte{116, 99, 5, 16, 0, 0}, []byte("salt32bytes-0123456789abcdefOK!X")...)
	return base64.StdEncoding.EncodeToString(append(out, ct...))
}

func pkcs7Pad(data []byte, bs int) []byte {
	pad := bs - len(data)%bs
	for i := 0; i < pad; i++ {
		data = append(data, byte(pad))
	}
	return data
}

func TestTcDecryptRoundtrip(t *testing.T) {
	iv := [16]byte{}
	_, _ = rand.Read(iv[:])
	payload, _ := json.Marshal(map[string]any{
		"token": "header.payload.sig", "host": "https://api.trae.cn",
		"userId": "9001", "account": map[string]any{"username": " Tester "},
	})
	b64 := tcEncrypt(payload, pepperXor(woe[:], voe[:]), iv)
	auth := TcDecrypt(b64)
	if auth == nil {
		t.Fatal("解密失败（默认 pepper 模式）")
	}
	if auth["token"] != "header.payload.sig" {
		t.Fatalf("token=%v", auth["token"])
	}
	if auth["host"] != "https://api.trae.cn" {
		t.Fatalf("host=%v", auth["host"])
	}
	// 坏数据
	if TcDecrypt("not-base64!!") != nil {
		t.Fatal("坏 base64 应返回 nil")
	}
	if TcDecrypt("") != nil {
		t.Fatal("空串应返回 nil")
	}
}

func TestDeriveDeviceDeterministic(t *testing.T) {
	a := deriveDevice("u1", "", 0)
	b := deriveDevice("u1", "", 0)
	if a.DeviceID != b.DeviceID || a.MarketUserID != b.MarketUserID {
		t.Fatal("同 uid 同 attempt 必须恒定")
	}
	if len(a.DeviceID) < 8 || !isAllDigits(a.DeviceID) {
		t.Fatalf("device_id 必须纯数字: %q", a.DeviceID)
	}
	c := deriveDevice("u1", "", 1)
	if c.DeviceID == a.DeviceID {
		t.Fatal("attempt>0 应派生不同设备号")
	}
	// 真机号路径
	d := deriveDevice("u1", "3049374157909753", 0)
	if d.DeviceID != "3049374157909753" {
		t.Fatalf("真机号应原样使用: %q", d.DeviceID)
	}
}

func isAllDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return len(s) > 0
}

func TestVerify(t *testing.T) {
	// 构造含 data.id 的 JWT
	payload, _ := json.Marshal(map[string]any{
		"data": map[string]any{"id": 9001}, "exp": 253402300000,
	})
	head := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	body := base64.RawURLEncoding.EncodeToString(payload)
	token := head + "." + body + "."
	uid, err := Verify(token)
	if err != nil || uid != "9001" {
		t.Fatalf("uid=%q err=%v", uid, err)
	}
	_, err = Verify("bad.token")
	if err == nil {
		t.Fatal("非 JWT 应报错")
	}
}
