package webline

// ─── LongCat（美团，longcat.chat，cookie 会话线） ───
//
// POST summary 必须 body {}；未登录 = HTTP 401 或 200+{"code":401,"msg":"用户未登录…"}。
// expireTime 为 "YYYY-MM-DD HH:mm:ss"（UTC+8）。

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const longcatBase = "https://longcat.chat"

// FetchLongcatProfile GET /api/v1/user-current。
func FetchLongcatProfile(ctx context.Context, cookie string) (userID, name, email string, err error) {
	c := &CookieClient{Cookie: cookie, Referer: longcatBase + "/platform/usage"}
	m, err := getJSON(ctx, longcatBase+"/api/v1/user-current", func(h http.Header) {
		c.headers(h)
	})
	if err != nil {
		return "", "", "", err
	}
	d := mget(m, "data")
	if d == nil {
		d = mget(m, "user")
	}
	if d == nil {
		return "", "", "", errors.New("LongCat 会话已失效（user-current 无数据）")
	}
	userID = firstNonEmpty(dataStr(d, "userId", "id", "uid"))
	email = firstNonEmpty(dataStr(d, "email", "mail"))
	name = firstNonEmpty(dataStr(d, "name", "nickname", "username"))
	if userID == "" {
		return "", "", "", errors.New("user-current 未返回 userId")
	}
	return userID, name, email, nil
}

// longcatLot 资源包。
type longcatLot struct {
	Status       string
	Remaining    float64
	Total        float64
	Consumed     float64
	ExpireTime   string // ISO
	ConsumeOrder float64
	Category     string
	Source       string
}

// FetchLongcatQuota POST /api/pay/quota/metering/token-packs/summary。
func FetchLongcatQuota(ctx context.Context, cookie string) (*Quota, error) {
	c := &CookieClient{Cookie: cookie, Referer: longcatBase + "/platform/usage"}
	m, err := postJSON(ctx, longcatBase+"/api/pay/quota/metering/token-packs/summary", func(h http.Header) {
		c.headers(h)
		h.Set("Content-Type", "application/json")
		h.Set("Origin", longcatBase)
		h.Set("x-requested-with", "XMLHttpRequest")
		h.Set("m-appkey", "fe_com.sankuai.friday.longcat.platform")
		h.Set("X-Client-Language", "zh")
	}, map[string]any{})
	if err != nil {
		// 200+code 401 的形态
		if code := fnum(m["code"]); code == 401 {
			return nil, errors.New("LongCat 会话已失效（用户未登录），请重新捕获 cookie")
		}
		return nil, err
	}
	if code := fnum(m["code"]); code != 0 && code != 200 {
		if code == 401 {
			return nil, errors.New("LongCat 会话已失效（用户未登录），请重新捕获 cookie")
		}
		return nil, fmt.Errorf("LongCat 业务错误（code=%d %s）", int(code), sstr(m["msg"]))
	}
	d := mget(m, "data")
	if d == nil {
		return nil, errors.New("summary 无 data")
	}
	var lots []longcatLot
	collect := func(o map[string]any) {
		if o == nil {
			return
		}
		lots = append(lots, longcatLot{
			Status:       sstr(o["status"]),
			Remaining:    fnum(o["remainingToken"]),
			Total:        fnum(o["totalToken"]),
			Consumed:     fnum(o["consumedToken"]),
			ExpireTime:   cstToISO(sstr(o["expireTime"])),
			ConsumeOrder: fnum(o["consumeOrder"]),
			Category:     sstr(o["grantCategory"]),
			Source:       sstr(o["source"]),
		})
	}
	collect(fobj(d["currentLot"]))
	for _, it := range farr(d["otherLots"]) {
		collect(fobj(it))
	}
	q := &Quota{Unit: "Token"}
	n := 0
	for _, l := range lots {
		if l.Status != "ACTIVE" && l.Status != "" {
			continue
		}
		n++
		q.Total += l.Total
		q.Used += l.Consumed
		q.Remaining += l.Remaining
	}
	if n == 0 {
		return nil, errors.New("无可用 Token 资源包")
	}
	// 消耗顺序 = consumeOrder 升序（官方：赠送先扣、近到期先扣）
	for i := 0; i < len(lots); i++ {
		for j := i + 1; j < len(lots); j++ {
			if lots[j].ConsumeOrder < lots[i].ConsumeOrder {
				lots[i], lots[j] = lots[j], lots[i]
			}
		}
	}
	idx := 0
	for _, l := range lots {
		if l.Status != "ACTIVE" && l.Status != "" {
			continue
		}
		idx++
		label := "资源包"
		if l.Category == "GIFT" || l.Source == "FREE_PACK" {
			label = "获赠资源包"
		}
		q.Parts = append(q.Parts, Part{
			Name:      fmt.Sprintf("%s %d", label, idx),
			Total:     l.Total,
			Used:      l.Consumed,
			Remaining: l.Remaining,
			ExpiresAt: l.ExpireTime,
		})
	}
	return q, nil
}

// cstToISO "YYYY-MM-DD HH:mm:ss"（UTC+8）→ ISO。
func cstToISO(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	t, err := time.ParseInLocation("2006-01-02 15:04:05", s, time.FixedZone("CST", 8*3600))
	if err != nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
