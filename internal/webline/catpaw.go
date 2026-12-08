package webline

// ─── 妙手 CatPaw（美团，catx.nocode.cn） ───
//
// 信封 {code:0, message, data}；code===401 或 message 匹配 未登录/登录失效 → 凭据失效。
// availableCredits 缺失要判 empty 而非 0（Number(null)===0 是 CreditDaddy 踩过的坑）。

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"
)

const catpawBase = "https://catx.nocode.cn"

var catpawAuthDeadRe = regexp.MustCompile(`未登录|登录失效`)

// CatpawClient 妙手客户端。
type CatpawClient struct {
	Token string
}

func (c *CatpawClient) headers(h http.Header) {
	h.Set("X-Auth-Token", c.Token)
	h.Set("Accept", "application/json")
}

func catpawEnvelope(m map[string]any) (map[string]any, error) {
	code := fnum(m["code"])
	msg := sstr(m["message"])
	if code != 0 {
		if code == 401 || catpawAuthDeadRe.MatchString(msg) {
			return nil, errors.New("妙手凭据已失效（未登录/登录失效），请到客户端重新登录后重新导入")
		}
		return nil, errors.New("妙手业务错误（code=" + fnumStr(code) + " " + msg + "）")
	}
	d := mget(m, "data")
	if d == nil {
		return nil, errors.New("响应缺 data")
	}
	return d, nil
}

func fnumStr(f float64) string {
	if f == float64(int64(f)) {
		return itoa(int64(f))
	}
	return strings.TrimRight(strings.TrimRight(itoaF(f), "0"), ".")
}

func itoa(v int64) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func itoaF(f float64) string {
	return itoa(int64(f)) + "." + itoa(int64((f-float64(int64(f)))*1000000+0.5))
}

// CatpawVerifier 便捷验证器（core 导入用）。
type CatpawVerifier struct{ Token string }

// Verify 验证并返回资料。
func (v CatpawVerifier) Verify(ctx context.Context) (*CatpawProfile, error) {
	return (&CatpawClient{Token: v.Token}).FetchProfile(ctx)
}

// CatpawProfile current-user 结果。
type CatpawProfile struct {
	UserID string
	Name   string
	Mobile string
	Avatar string
}

// FetchProfile GET /api/gateway/auth/current-user。
func (c *CatpawClient) FetchProfile(ctx context.Context) (*CatpawProfile, error) {
	m, err := getJSON(ctx, catpawBase+"/api/gateway/auth/current-user", c.headers)
	if err != nil {
		return nil, err
	}
	d, err := catpawEnvelope(m)
	if err != nil {
		return nil, err
	}
	p := &CatpawProfile{
		UserID: sstr(d["userId"]),
		Name:   sstr(d["name"]),
		Mobile: sstr(d["mobile"]),
		Avatar: sstr(d["avatarUrl"]),
	}
	if p.UserID == "" {
		return nil, errors.New("current-user 未返回 userId")
	}
	return p, nil
}

// FetchQuota GET /api/gateway/credit/balance。
func (c *CatpawClient) FetchQuota(ctx context.Context) (*Quota, error) {
	m, err := getJSON(ctx, catpawBase+"/api/gateway/credit/balance", c.headers)
	if err != nil {
		return nil, err
	}
	d, err := catpawEnvelope(m)
	if err != nil {
		return nil, err
	}
	av := d["availableCredits"]
	q := &Quota{Unit: "Credits"}
	switch v := av.(type) {
	case float64:
		q.Total = v
		q.Remaining = v
	case nil, string:
		if av == nil || sstr(av) == "" {
			return nil, errors.New("balance 未返回 availableCredits（empty，不是 0）")
		}
	}
	if plan := mget(d, "userPlan"); plan != nil {
		name := sstr(plan["planName"])
		if name == "" {
			if plan["pro"] == true {
				name = "专业版"
			} else {
				name = "体验版"
			}
		}
		q.Plan = name
		if ms := fnum(plan["nextRefreshTime"]); ms > 0 {
			q.PlanExpAt = secToISO(ms)
		}
		if st := sstr(plan["status"]); st != "" && st != "active" {
			q.Remaining = 0
		}
	}
	q.Parts = append(q.Parts, Part{Name: "可用额度", Total: q.Total, Remaining: q.Remaining,
		ExpiresAt: q.PlanExpAt})
	return q, nil
}
