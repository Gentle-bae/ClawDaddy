package webline

// ─── Mirasim（auth.mirasim.ai + relay.mirasim.ai） ───
//
// access_token 约 1 小时过期；refresh_token 一次性轮换（响应新值必须落盘）。
// limits：滚动窗口（5h / 7d），瓶颈窗口决定可用百分比。

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

const (
	mirasimAuth  = "https://auth.mirasim.ai"
	mirasimRelay = "https://relay.mirasim.ai"
)

// MirasimProfile auth/me 结果。
type MirasimProfile struct {
	ID        string
	Name      string
	Email     string
	Plan      string
	PlanExpAt string
}

// MirasimClient mirasim 客户端。
type MirasimClient struct {
	Token        string
	RefreshToken string
}

func (c *MirasimClient) authHeaders(h http.Header) {
	h.Set("Authorization", "Bearer "+c.Token)
	h.Set("Accept", "application/json")
}

// FetchProfile GET /auth/me。
func (c *MirasimClient) FetchProfile(ctx context.Context) (*MirasimProfile, error) {
	m, err := getJSON(ctx, mirasimAuth+"/auth/me", c.authHeaders)
	if err != nil {
		return nil, err
	}
	p := &MirasimProfile{
		ID:    sstr(m["id"]),
		Name:  firstNonEmpty(sstr(m["name"]), sstr(m["email"])),
		Email: sstr(m["email"]),
		Plan:  strings.ToUpper(sstr(m["plan"])),
	}
	if exp := fnum(m["plan_exp"]); exp > 0 {
		p.PlanExpAt = secToISO(exp)
	}
	if p.ID == "" {
		return nil, errors.New("auth/me 未返回用户 id")
	}
	return p, nil
}

// windowName 词典。
func windowName(k string) string {
	switch k {
	case "5h":
		return "5 小时窗口"
	case "7d":
		return "7 天全局窗口"
	case "7d_claude":
		return "7 天 Claude 上限"
	case "7d_sonnet":
		return "7 天 Sonnet 上限"
	case "7d_opus":
		return "7 天 Opus 上限"
	case "7d_fable":
		return "7 天 Fable 上限"
	}
	return k
}

// FetchQuota GET /v1/limits（x-mirasim-probe: usage）。
// 归一：total=100(%)，remaining=100-瓶颈已用%；瓶颈 = 7d 或 5h 中更低者（0% 优先）。
func (c *MirasimClient) FetchQuota(ctx context.Context) (*Quota, error) {
	m, err := getJSON(ctx, mirasimRelay+"/v1/limits", func(h http.Header) {
		c.authHeaders(h)
		h.Set("x-mirasim-probe", "usage")
	})
	if err != nil {
		return nil, err
	}
	q := &Quota{Unit: "%", Total: 100}
	q.Plan = "FREE"
	if m["paid"] == true {
		q.Plan = "PRO"
	}
	if m["suspended"] == true {
		q.Plan += "（已暂停）"
	}
	var parts []Part
	for _, it := range farr(m["windows"]) {
		o := fobj(it)
		if o == nil {
			continue
		}
		budget := fnum(o["budget"])
		used := fnum(o["used"])
		if budget <= 0 {
			continue
		}
		pct := used / budget * 100
		parts = append(parts, Part{
			Name:      windowName(sstr(o["name"])),
			Total:     100,
			Used:      fnum2(pct),
			Remaining: fnum2(100 - pct),
			ExpiresAt: secToISO(fnum(o["reset_at"])),
			Recurring: true,
		})
	}
	// 瓶颈
	bottleneck := 0.0
	for _, p := range parts {
		if strings.HasPrefix(p.Name, "7 天") || strings.HasPrefix(p.Name, "5 小时") {
			if p.Used > bottleneck || p.Used == 0 {
				bottleneck = p.Used
			}
			if p.Used == 0 {
				bottleneck = 0
				break
			}
		}
	}
	if len(parts) > 0 && bottleneck == 0 {
		// 无窗口数据时用最大已用
		for _, p := range parts {
			if p.Used > bottleneck {
				bottleneck = p.Used
			}
		}
	}
	q.Used = fnum2(bottleneck)
	q.Remaining = fnum2(100 - bottleneck)
	if m["suspended"] == true {
		q.Remaining = 0
	}
	q.Parts = parts
	return q, nil
}

// MirasimCreds 刷新结果。
type MirasimCreds struct {
	AccessToken  string
	RefreshToken string
	ExpiresAt    string
}

// jwtExp 解析 JWT payload 的 exp（秒）。
func jwtExp(tok string) string {
	ps := strings.Split(tok, ".")
	if len(ps) < 2 {
		return ""
	}
	seg := ps[1]
	if b, err := base64.RawURLEncoding.DecodeString(seg); err == nil {
		var m map[string]any
		if json.Unmarshal(b, &m) == nil {
			return secToISO(fnum(m["exp"]))
		}
	}
	return ""
}

// Refresh POST /auth/refresh（一次性轮换；调用方必须落盘新值）。
func (c *MirasimClient) Refresh(ctx context.Context) (*MirasimCreds, error) {
	if c.RefreshToken == "" {
		return nil, errors.New("无 refresh_token，无法自动续期")
	}
	m, err := postJSON(ctx, mirasimAuth+"/auth/refresh", func(h http.Header) {
		h.Set("Content-Type", "application/json")
		h.Set("Accept", "application/json")
	}, map[string]string{"refresh_token": c.RefreshToken})
	if err != nil {
		return nil, err
	}
	at := firstNonEmpty(sstr(m["access_token"]), sstr(m["accessToken"]))
	rt := firstNonEmpty(sstr(m["refresh_token"]), sstr(m["refreshToken"]))
	if at == "" {
		return nil, errors.New("refresh 未返回 access_token（refresh 链可能已作废）")
	}
	return &MirasimCreds{AccessToken: at, RefreshToken: rt, ExpiresAt: jwtExp(at)}, nil
}

// ExpiresAt access_token 的过期时间。
func (c *MirasimClient) ExpiresAt() string { return jwtExp(c.Token) }

// IsExpired 临期判断（<5 分钟刷新）。
func (c *MirasimClient) IsExpired(expiresAtISO string) bool {
	if expiresAtISO == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, expiresAtISO)
	if err != nil {
		return false
	}
	return t.Before(time.Now().Add(5 * time.Minute))
}
