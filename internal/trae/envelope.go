// Package trae 字节 Trae CN 产品线（CreditDaddy traeClient.js / traeLocal.js 移植）。
//
// 服务端 API（IDE 自用接口，须带全套 IDE 请求头）：
//
//	POST https://api.trae.cn/trae/api/v2/ug/checkin_credits/status   是否已签/可领额度
//	POST https://api.trae.cn/trae/api/v2/ug/checkin_credits/claim    领取（约 150 积分/天）
//	POST https://api.trae.cn/trae/api/v2/pay/ide_user_ent_usage      权益包（额度）
//	POST https://api.trae.cn/trae/api/v2/pay/ide_user_pay_status     套餐名
//
// 鉴权：authorization: Cloud-IDE-JWT <jwt>；x-device-id 必须 16 位纯数字（9074 风控）。
//
// 本机凭据：<userData>/User/globalStorage/storage.json 的 "iCubeAuthInfo://icube.cloudide"，
// 值为 Trae 自研 "tc" 信封（公开常量表混淆，AES-128-CBC + SHA512 完整性校验）。
package trae

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
)

// byteCrypto 四常量表（Trae CN resources/app/out/main.js 提取）。
var woe = [64]byte{82, 9, 106, 213, 48, 54, 165, 56, 191, 64, 163, 158, 129, 243, 215, 251, 124, 227, 57, 130, 155, 47, 255, 135, 52, 142, 67, 68, 196, 222, 233, 203, 84, 123, 148, 50, 166, 194, 35, 61, 238, 76, 149, 11, 66, 250, 195, 78, 8, 46, 161, 102, 40, 217, 36, 178, 118, 91, 162, 73, 109, 139, 209, 37}
var voe = [64]byte{31, 221, 168, 51, 136, 7, 199, 49, 177, 18, 16, 89, 39, 128, 236, 95, 96, 81, 127, 169, 25, 181, 74, 13, 45, 229, 122, 159, 147, 201, 156, 239, 160, 224, 59, 77, 174, 42, 245, 176, 200, 235, 187, 60, 131, 83, 153, 97, 23, 43, 4, 126, 186, 119, 214, 38, 225, 105, 20, 99, 85, 33, 12, 125}
var joe = [64]byte{191, 192, 216, 250, 122, 246, 220, 97, 31, 254, 98, 27, 8, 72, 71, 176, 135, 99, 96, 18, 127, 101, 203, 104, 211, 102, 191, 125, 37, 72, 150, 156, 51, 229, 121, 35, 17, 153, 141, 177, 110, 131, 150, 128, 172, 255, 254, 6, 18, 140, 55, 62, 236, 249, 135, 64, 135, 12, 117, 4, 89, 149, 168, 209}
var hoe = [64]byte{246, 204, 26, 232, 232, 70, 129, 109, 223, 146, 169, 242, 23, 241, 105, 145, 50, 196, 165, 42, 254, 120, 3, 54, 244, 207, 209, 85, 53, 6, 138, 106, 175, 148, 31, 204, 186, 186, 165, 182, 87, 142, 49, 10, 39, 110, 26, 154, 86, 56, 173, 125, 18, 64, 198, 225, 99, 99, 83, 82, 191, 134, 76, 170}

var tcHeader = []byte{116, 99, 5, 16, 0, 0} // "tc\x05\x10\x00\x00"

func pepperXor(a, b []byte) []byte {
	out := make([]byte, len(a))
	for i := range a {
		out[i] = a[i] ^ b[i]
	}
	return out
}

func sha512Sum(b []byte) []byte {
	h := sha512.New()
	h.Write(b)
	return h.Sum(nil)
}

// TcDecrypt 解 "tc" 信封（默认 AES 模式失败回落 AES_PRIVATE 模式）。
// 明文前 64B 为 body 的 SHA512 校验值。解不开返回 nil。
func TcDecrypt(b64 string) map[string]any {
	if b64 == "" {
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(trimSpace(b64))
	if err != nil {
		return nil
	}
	if len(raw) < 54 {
		return nil
	}
	for i := 0; i < len(tcHeader); i++ {
		if raw[i] != tcHeader[i] {
			return nil
		}
	}
	cipherText := raw[38:]
	peppers := [][]byte{
		pepperXor(woe[:], voe[:]),
		pepperXor(joe[:], hoe[:]),
	}
	for _, p := range peppers {
		h1 := sha512Sum(raw[6:38])
		hh := sha512.Sum512(append(h1, p...))
		key := hh[:16]
		iv := hh[16:32]
		block, err := aes.NewCipher(key)
		if err != nil {
			continue
		}
		if len(cipherText)%aes.BlockSize != 0 || len(cipherText) == 0 {
			continue
		}
		mode := cipher.NewCBCDecrypter(block, iv)
		plain := make([]byte, len(cipherText))
		mode.CryptBlocks(plain, cipherText)
		plain, err = pkcs7Unpad(plain, aes.BlockSize)
		if err != nil {
			continue
		}
		if len(plain) <= 64 {
			continue
		}
		body := plain[64:]
		sum := sha512Sum(body)
		if !bytesEqual(sum, plain[:64]) {
			continue
		}
		var m map[string]any
		if json.Unmarshal(body, &m) == nil {
			return m
		}
	}
	return nil
}

func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, errors.New("长度不合法")
	}
	pad := int(data[len(data)-1])
	if pad == 0 || pad > blockSize || pad > len(data) {
		return nil, errors.New("padding 不合法")
	}
	for _, b := range data[len(data)-pad:] {
		if int(b) != pad {
			return nil, errors.New("padding 不合法")
		}
	}
	return data[:len(data)-pad], nil
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}

func trimSpace(s string) string {
	start, end := 0, len(s)
	for start < end && (s[start] == ' ' || s[start] == '\n' || s[start] == '\t' || s[start] == '\r') {
		start++
	}
	for end > start && (s[end-1] == ' ' || s[end-1] == '\n' || s[end-1] == '\t' || s[end-1] == '\r') {
		end--
	}
	return s[start:end]
}

var _ = fmt.Sprintf // keep fmt for tests
var _ hash.Hash = nil
