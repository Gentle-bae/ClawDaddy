package autoclaw

import (
	"encoding/base64"
	"encoding/json"
	"strings"
)

// JWTClaim JWT payload 中关注的字段。
type JWTClaim struct {
	SourceID string `json:"source_id"`
	UserID   any    `json:"user_id"`
	DeviceID string `json:"device_id"`
	Exp      int64  `json:"exp"`
	Iat      int64  `json:"iat"`
}

// BareToken 去掉（可能重复的）"Bearer " 前缀与引号空白；兼容 cookie 粘贴形态
// （"token=xxx" / "access_token=xxx"）。
func BareToken(v string) string {
	s := strings.TrimSpace(v)
	s = strings.Trim(s, "\"'")
	for {
		lower := strings.ToLower(s)
		if strings.HasPrefix(lower, "bearer ") {
			s = strings.TrimSpace(s[7:])
			continue
		}
		break
	}
	// cookie 粘贴形态：取 access_token= / token= 之后、分隔符之前
	for _, key := range []string{"access_token=", "token="} {
		if i := strings.LastIndex(s, key); i >= 0 {
			rest := s[i+len(key):]
			if j := strings.IndexAny(rest, ";,& \t"); j >= 0 {
				rest = rest[:j]
			}
			rest = strings.Trim(rest, "\"'")
			if rest != "" {
				s = rest
			}
			break
		}
	}
	return strings.TrimSpace(s)
}

// JWTPayload 解 JWT payload（不验签：只解自己账号的 claim）。
func JWTPayload(token string) *JWTClaim {
	tok := BareToken(token)
	parts := strings.Split(tok, ".")
	if len(parts) < 2 {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		// 宽松：标准 base64 也试一次
		raw, err = base64.URLEncoding.DecodeString(parts[1])
		if err != nil {
			return nil
		}
	}
	var p JWTClaim
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil
	}
	return &p
}

// RegionOfToken token 归属线：source_id 以 "agent" 开头 = CN（+86 短信号），否则 intl（OAuth）。
// 返回 "cn" / "intl" / ""（解不出）。
func RegionOfToken(token string) string {
	p := JWTPayload(token)
	if p == nil || p.SourceID == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(p.SourceID), "agent") {
		return "cn"
	}
	return "intl"
}

// ExpiresAtSec access JWT 到期秒（exp 缺失按 iat+5h 兜底；解不出返回 0）。
func ExpiresAtSec(token string) int64 {
	p := JWTPayload(token)
	if p == nil {
		return 0
	}
	if p.Exp > 0 {
		return p.Exp
	}
	if p.Iat > 0 {
		return p.Iat + 5*3600
	}
	return 0
}

// DeviceIDOfToken JWT 里的 device_id claim。
func DeviceIDOfToken(token string) string {
	p := JWTPayload(token)
	if p == nil {
		return ""
	}
	return p.DeviceID
}

// UserIDOfToken JWT 里的 user_id（数字或字符串统一成字符串）。
func UserIDOfToken(token string) string {
	p := JWTPayload(token)
	if p == nil || p.UserID == nil {
		return ""
	}
	switch v := p.UserID.(type) {
	case string:
		return v
	case float64:
		if v == float64(int64(v)) {
			return marshalJSON(int64(v))
		}
		return marshalJSON(v)
	default:
		return marshalJSON(v)
	}
}

func marshalJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

// RegionOfTokenLabel 区域的中文标签（UI 用）。
func RegionOfTokenLabel(region string) string {
	switch region {
	case "cn":
		return "国内版"
	case "intl":
		return "国际版"
	}
	return ""
}
