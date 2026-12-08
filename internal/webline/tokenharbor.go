package webline

// ─── Token Harbor（tokenharbor.ai，cookie + dashboard HTML 快照线） ───
//
// 无 JSON API 被官方客户端调用；配额数字只出现在 dashboard HTML。
// 会话判定：HTTP 401/403 → 失效；200 且含 "Free allowance" 或 userEmail → 有效。

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const thBase = "https://tokenharbor.ai"

// thHTML GET dashboard HTML（浏览器形头）。
func thHTML(ctx context.Context, cookie string) (string, error) {
	data, err := doHTTP(ctx, http.MethodGet, thBase+"/dashboard", func(h http.Header) {
		h.Set("Cookie", cookie)
		h.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
		h.Set("Accept-Language", "en-US,en;q=0.5")
		h.Set("Referer", thBase+"/")
		h.Set("Upgrade-Insecure-Requests", "1")
		h.Set("User-Agent", browserUA)
	}, nil)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

var (
	thEmailRe = regexp.MustCompile(`userEmail[\"]*:[\"]*([^\\",]+@[^\\",]+)`)
	thAnyMail = regexp.MustCompile(`[\w.+-]+@[\w-]+\.[\w.]+`)
	thUsedPct = regexp.MustCompile(`(?i)Free allowance[\s\S]*?(\d+)%\s*(?:used|of total)`)
	thUsedAlt = regexp.MustCompile(`(?i)Free allowance[\s\S]{0,400}?(\d+)`)
	thResetRe = regexp.MustCompile(`(?i)Resets?\s+(?:in\s+)?(?:(\d+)\s*[dD])?\s*(?:(\d+)\s*[hH])?\s*(?:(\d+)\s*[mM])?`)
	thLoginRe = regexp.MustCompile(`(?i)sign\s?in|log\s?in`)
)

// TokenHarborCheck 会话检查结果。
type TokenHarborCheck struct {
	Valid    bool
	Email    string
	UsedPct  float64 // 已用百分比
	ResetAt  string  // ISO（估算）
	Snapshot bool    // 是否拿到快照
}

// ProbeTokenHarbor 探测 dashboard。
func ProbeTokenHarbor(ctx context.Context, cookie string) (*TokenHarborCheck, error) {
	html, err := thHTML(ctx, cookie)
	if err != nil {
		return nil, err
	}
	ch := &TokenHarborCheck{}
	if thEmailRe.MatchString(html) {
		ch.Email = thEmailRe.FindStringSubmatch(html)[1]
	} else if m := thAnyMail.FindString(html); m != "" {
		ch.Email = m
	}
	ch.Valid = strings.Contains(html, "Free allowance") || ch.Email != ""
	if !ch.Valid && thLoginRe.MatchString(html) {
		return nil, errors.New("Token Harbor 会话已失效（被挡回登录页），请重新捕获 cookie")
	}
	if !ch.Valid {
		return nil, errors.New("Token Harbor 页面无法确认会话（可能被边缘节点拦截），请重试或重新捕获")
	}
	// used%（快照）
	if m := thUsedPct.FindStringSubmatch(html); m != nil {
		fmt.Sscanf(m[1], "%f", &ch.UsedPct)
	} else if m := thUsedAlt.FindStringSubmatch(html); m != nil {
		fmt.Sscanf(m[1], "%f", &ch.UsedPct)
	}
	if ch.UsedPct > 0 || strings.Contains(html, "Free allowance") {
		ch.Snapshot = true
	}
	if m := thResetRe.FindStringSubmatch(html); m != nil {
		var d, h, min int
		fmt.Sscanf(m[1], "%d", &d)
		fmt.Sscanf(m[2], "%d", &h)
		fmt.Sscanf(m[3], "%d", &min)
		if d > 0 || h > 0 || min > 0 {
			ch.ResetAt = time.Now().Add(time.Duration(d*24+h)*time.Hour + time.Duration(min)*time.Minute).UTC().Format(time.RFC3339)
		}
	}
	return ch, nil
}

// TokenHarborQuota 快照转额度视图（percentScale：total=100，remaining=100-used）。
func TokenHarborQuota(ch *TokenHarborCheck) *Quota {
	used := ch.UsedPct
	q := &Quota{Unit: "%", Total: 100, Used: used, Remaining: 100 - used}
	q.Parts = append(q.Parts, Part{
		Name: "Free allowance", Total: 100, Used: used, Remaining: 100 - used,
		ExpiresAt: ch.ResetAt, Recurring: true,
	})
	return q
}
