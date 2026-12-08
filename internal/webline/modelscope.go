package webline

// ─── ModelScope 魔搭（cookie 会话线） ───
//
// 信封差异：/openapi/ 为小写 {data,...}；/api/v1/users/* 为大写 {Code,Message,Success,Data}。
// balance 字段宽容解析（字段名会漂移，照抄候选顺序）。值 ×100 取整（魔粒口径）。

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"
)

const msBase = "https://modelscope.cn"

// CookieClient 通用 cookie 会话客户端。
type CookieClient struct {
	Cookie  string
	Base    string
	Referer string
}

func (c *CookieClient) headers(h http.Header) {
	h.Set("Accept", "application/json, text/plain, */*")
	h.Set("Cookie", c.Cookie)
	if c.Referer != "" {
		h.Set("Referer", c.Referer)
	}
	h.Set("User-Agent", browserUA)
}

// MSProfile 身份（login/info 与 users/info 合并）。
type MSProfile struct {
	ID    string
	Name  string
	Email string
}

// FetchModelScopeProfile 双接口合并身份。
func FetchModelScopeProfile(ctx context.Context, cookie string) (*MSProfile, error) {
	c := &CookieClient{Cookie: cookie, Referer: msBase + "/"}
	p := &MSProfile{}
	// login/info（大写信封，有 Name）
	if m, err := getJSON(ctx, msBase+"/api/v1/users/login/info", c.headers); err == nil {
		if d := mget(m, "Data"); d != nil || m["Data"] != nil {
			data := mget(m, "Data")
			p.ID = firstNonEmpty(p.ID, dataID(data))
			p.Name = firstNonEmpty(p.Name, dataStr(data, "Name", "name", "user_name", "nick"))
		}
	}
	// users/info（大写信封，有 email）
	if m, err := getJSON(ctx, msBase+"/api/v1/users/info", c.headers); err == nil {
		if data := mget(m, "Data"); data != nil {
			p.ID = firstNonEmpty(p.ID, dataID(data))
			p.Email = firstNonEmpty(p.Email, dataStr(data, "email", "Email", "user_email", "mail"))
			if ee := farr(data["email_extra"]); len(ee) > 0 && p.Email == "" {
				for _, e := range ee {
					if o := fobj(e); o != nil && sstr(o["identity"]) == "user" {
						p.Email = sstr(o["email"])
						break
					}
				}
			}
		}
	}
	if p.ID == "" && p.Name == "" && p.Email == "" {
		return nil, errors.New("魔搭会话已失效（两个身份接口均未取到用户）")
	}
	return p, nil
}

func dataID(m map[string]any) string {
	for _, k := range []string{"user_id", "userId", "id", "uid", "UserID", "UserId"} {
		if v := sstr(m[k]); v != "" {
			return v
		}
		if f := fnum(m[k]); f > 0 {
			return fmt.Sprintf("%d", int64(f))
		}
	}
	return ""
}

func dataStr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v := sstr(m[k]); v != "" {
			return v
		}
	}
	return ""
}

// FetchModelScopeQuota 魔粒余额（balance 即探测：失败 = 会话失效）。
func FetchModelScopeQuota(ctx context.Context, cookie string) (*Quota, error) {
	c := &CookieClient{Cookie: cookie, Referer: msBase + "/magicube/usage?tab=earn"}
	m, err := getJSON(ctx, msBase+"/openapi/v1/magicubes/balance", c.headers)
	if err != nil {
		return nil, err
	}
	container := mget(m, "data")
	if container == nil {
		container = mget(m, "result")
	}
	if container == nil {
		container = m
	}
	// 候选字段顺序（照抄源码）
	val := -1.0
	for _, k := range []string{"total_balance", "totalBalance", "available_balance", "availableBalance",
		"balance", "amount", "total", "magicube", "magicubes", "available"} {
		if f := fnum(container[k]); f >= 0 && (f > 0 || k == "total_balance" || k == "available_balance") {
			val = f
			break
		}
	}
	if val < 0 {
		if b := mget(container, "balance"); b != nil {
			val = firstPos(fnum(b["amount"]), fnum(b["total"]))
		}
	}
	if val < 0 {
		val = fnum(container["balance"])
	}
	if val < 0 {
		return nil, errors.New("魔搭余额字段解析失败（会话可能已失效）")
	}
	total := float64(int64(val*100 + 0.5))
	q := &Quota{Unit: "魔粒", Total: total, Remaining: total}
	q.Parts = append(q.Parts, Part{Name: "魔粒余额", Total: total, Remaining: total})
	// 发放记录：今日（expire_days∈(0,1] 且日期=今天）与长期
	if tm, err := getJSON(ctx, msBase+"/openapi/v1/magicubes/transactions?page=1&page_size=50", c.headers); err == nil {
		today := time.Now().Format("2006-01-02")
		var todaySum, longSum float64
		for _, it := range farr(mget(tm, "data")["list"]) {
			o := fobj(it)
			if o == nil || sstr(o["type"]) != "EARN" {
				continue
			}
			ed := fnum(o["expire_days"])
			amt := firstPos(fnum(o["total_amount"]), fnum(o["amount"]))
			date := sstr(o["date"])
			if date == "" {
				date = sstr(o["gmt_created"])
			}
			if len(date) >= 10 {
				date = date[:10]
			}
			if ed > 0 && ed <= 1 && date == today {
				todaySum += amt
			} else {
				longSum += amt
			}
		}
		todaySum = float64(int64(todaySum*100 + 0.5))
		longSum = float64(int64(longSum*100 + 0.5))
		if todaySum > total {
			todaySum = total
		}
		if longSum+todaySum > total {
			longSum = total - todaySum
		}
		if longSum < 0 {
			longSum = 0
		}
		q.Parts = append(q.Parts,
			Part{Name: "今日发放（短期）", Total: todaySum, Remaining: todaySum},
			Part{Name: "长期魔粒", Total: longSum, Remaining: longSum})
	}
	return q, nil
}

func firstPos(vs ...float64) float64 {
	for _, v := range vs {
		if v > 0 {
			return v
		}
	}
	return 0
}
