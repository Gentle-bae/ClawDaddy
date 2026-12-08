// Package workbuddy 腾讯 CodeBuddy / WorkBuddy 产品线（CreditDaddy workbuddyClient.js 移植）。
//
// 协议口径（2026-11 实测）：
//
//	POST {host}/v2/billing/meter/checkin-activity-status   今日是否已签、连签天数
//	POST {host}/v2/billing/meter/daily-checkin             签到（400+10001/"已签到"=已签）
//	POST {host}/v2/billing/meter/get-user-resource         积分包（data.Response.Data.Accounts[]）
//	POST {host}/v2/plugin/auth/token/refresh               刷新（X-Refresh-Token 头）
//	POST {host}/billing/meter/compensation-status 等网页活动端点（额外补偿/首月赠礼）
//
// 请求头：Authorization Bearer + X-User-Id（JWT sub）+ X-Domain。
//
// 登录 token 是 Keycloak JWT，签发方决定归属与 API 域名：
//
//	www.codebuddy.cn / www.workbuddy.cn / copilot.tencent.com → 国内版
//	www.codebuddy.ai / www.workbuddy.ai / workbuddy.cc        → 国际版
package workbuddy

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Provider 常量（store.Account.Provider 取值）。
const (
	ProviderCN   = "workbuddy"
	ProviderIntl = "workbuddy-intl"
)

// TokenInfo token 归属解析结果（inspectToken 对齐）。
type TokenInfo struct {
	Provider  string `json:"provider"` // workbuddy / workbuddy-intl / ""
	Host      string `json:"host"`
	UID       string `json:"uid"`
	ExpiresAt string `json:"expires_at"`
	Name      string `json:"name"`
	Phone     string `json:"phone"`
}

var phoneRe = regexp.MustCompile(`^1\d{10}$`)
var intlIssRe = regexp.MustCompile(`(?:codebuddy|workbuddy)\.ai$|workbuddy\.cc$`)
var cnIssRe = regexp.MustCompile(`(?:codebuddy|workbuddy)\.cn$|copilot\.tencent\.com$`)

// DecodeJWT 解 JWT payload（不验签：本工具只读本机自有凭据）。
func DecodeJWT(token string) map[string]any {
	seg := ""
	if parts := strings.Split(strings.TrimSpace(token), "."); len(parts) >= 2 {
		seg = parts[1]
	}
	b64 := strings.NewReplacer("-", "+", "_", "/").Replace(seg)
	if pad := len(b64) % 4; pad != 0 {
		b64 += strings.Repeat("=", 4-pad)
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return m
}

// IssHost 从 JWT iss 提取 host。
func IssHost(m map[string]any) string {
	iss := jstr(m, "iss")
	if iss == "" {
		return ""
	}
	if u, err := url.Parse(iss); err == nil && u.Host != "" {
		return u.Host
	}
	return ""
}

// InspectToken 从 token 推断归属；不是 CodeBuddy 系 token 时 Provider 为空。
func InspectToken(token string) *TokenInfo {
	c := DecodeJWT(token)
	info := &TokenInfo{}
	if c == nil {
		return info
	}
	info.Host = IssHost(c)
	if info.Host != "" && intlIssRe.MatchString(info.Host) {
		info.Provider = ProviderIntl
	} else if info.Host != "" && cnIssRe.MatchString(info.Host) {
		info.Provider = ProviderCN
	}
	info.UID = jstr(c, "sub")
	if exp := jnum(c, "exp"); exp > 0 {
		info.ExpiresAt = time.Unix(int64(exp), 0).UTC().Format(time.RFC3339)
	}
	info.Name = firstStr(c, "name", "preferred_username", "nickname")
	for _, k := range []string{"phone_number", "phoneNumber", "mobile", "preferred_username"} {
		v := strings.TrimSpace(jstr(c, k))
		if phoneRe.MatchString(v) {
			info.Phone = v
			break
		}
	}
	return info
}

func firstStr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// APIHost API 域名：优先记录的 domain，其次 token 签发方，最后按区域默认。
func APIHost(domain, token, provider string) string {
	if strings.TrimSpace(domain) != "" {
		return strings.TrimSpace(domain)
	}
	host := IssHost(DecodeJWT(token))
	if host != "" && host != "copilot.tencent.com" {
		return host
	}
	if provider == ProviderIntl {
		return "www.codebuddy.ai"
	}
	return "www.codebuddy.cn"
}

// IsExpired token 是否临期（5 分钟 skew）。
func IsExpired(expiresAt string) bool {
	if expiresAt == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, expiresAt)
	if err != nil {
		return false
	}
	return t.Add(-5 * time.Minute).Before(time.Now())
}
