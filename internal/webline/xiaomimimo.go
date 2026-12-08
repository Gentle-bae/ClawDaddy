package webline

// ─── 小米 MiMo（platform.xiaomimimo.com，cookie 会话线） ───
//
// profile 兼探测/验证；balance 候选字段宽容解析（字段名会漂移，照抄源码候选顺序）。

import (
	"context"
	"errors"
	"net/http"
)

const mimoBase = "https://platform.xiaomimimo.com"

func mimoHeaders(cookie, referer string) func(http.Header) {
	return func(h http.Header) {
		h.Set("Cookie", cookie)
		h.Set("Referer", referer)
		h.Set("Accept", "application/json, text/plain, */*")
		h.Set("User-Agent", browserUA)
	}
}

// MimoProfile userProfile 结果。
type MimoProfile struct {
	UserID   string
	UserName string
}

// FetchMimoProfile GET /api/v1/userProfile。
func FetchMimoProfile(ctx context.Context, cookie string) (*MimoProfile, error) {
	m, err := getJSON(ctx, mimoBase+"/api/v1/userProfile", mimoHeaders(cookie, mimoBase+"/"))
	if err != nil {
		return nil, err
	}
	d := container(m)
	p := &MimoProfile{
		UserID: firstNonEmpty(
			dataStr(d, "userId", "user_id", "id", "uid"),
			dataStr(m, "userId")),
		UserName: firstNonEmpty(
			dataStr(d, "userName", "user_name", "nickname", "name", "email"),
			dataStr(m, "userName")),
	}
	if p.UserID == "" {
		return nil, errors.New("未能提取 userId（会话可能已失效）")
	}
	return p, nil
}

// container data ?? result ?? body。
func container(m map[string]any) map[string]any {
	if d := mget(m, "data"); d != nil {
		return d
	}
	if r := mget(m, "result"); r != nil {
		return r
	}
	return m
}

// MimoBalance 余额三元组。
type MimoBalance struct {
	Balance float64
	Cash    float64
	Voucher float64
}

// FetchMimoBalance GET /api/v1/balance。
func FetchMimoBalance(ctx context.Context, cookie, userID string) (*MimoBalance, *Quota, error) {
	ref := mimoBase + "/"
	if userID != "" {
		ref = mimoBase + "/console/balance?userId=" + userID
	}
	m, err := getJSON(ctx, mimoBase+"/api/v1/balance", mimoHeaders(cookie, ref))
	if err != nil {
		return nil, nil, err
	}
	d := container(m)
	cands := []float64{
		fnum(d["availableBalance"]), fnum(d["available_balance"]), fnum(d["balance"]),
		fnum(d["totalBalance"]), fnum(d["total_balance"]), fnum(d["cashBalance"]),
		fnum(d["cash_balance"]), fnum(d["amount"]), fnum(m["balance"]),
	}
	bal := firstPos(cands...)
	cash := firstPos(fnum(d["cashBalance"]), fnum(d["cash_balance"]))
	voucher := firstPos(fnum(d["giftBalance"]), fnum(d["gift_balance"]), fnum(d["voucherBalance"]), fnum(d["voucher_balance"]))
	if bal <= 0 && cash <= 0 && voucher <= 0 {
		return nil, nil, errors.New("余额字段解析失败（会话可能已失效）")
	}
	b := &MimoBalance{Balance: fnum2(bal), Cash: fnum2(cash), Voucher: fnum2(voucher)}
	q := &Quota{Unit: "CNY", Total: b.Balance, Remaining: b.Balance, Plan: "控制台充值余额"}
	q.Parts = append(q.Parts, Part{Name: "现金余额", Total: b.Cash, Remaining: b.Cash})
	if b.Voucher > 0 {
		q.Parts = append(q.Parts, Part{Name: "赠送余额", Total: b.Voucher, Remaining: b.Voucher})
	}
	return b, q, nil
}
