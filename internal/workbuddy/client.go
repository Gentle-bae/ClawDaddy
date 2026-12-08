package workbuddy

// ─── WorkBuddy 服务端客户端（workbuddyClient.js 对齐） ───

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const (
	userAgent       = "CLI/2.108.1 CodeBuddy/2.108.1"
	cnDefaultHost   = "www.codebuddy.cn"
	intlDefaultHost = "www.codebuddy.ai"
	refreshHostCN2  = "copilot.tencent.com"
)

// Account 客户端用的账号参数（core 层组装，凭据已解密）。
type Account struct {
	ID           string
	Token        string
	RefreshToken string
	UID          string
	Provider     string // workbuddy / workbuddy-intl
	Domain       string // meta.domain
	EnterpriseID string // meta.enterpriseId
	ExpiresAt    string
}

// Host API 域名。
func (a *Account) Host() string { return APIHost(a.Domain, a.Token, a.Provider) }

func (a *Account) headers() map[string]string {
	h := map[string]string{
		"Accept":        "application/json",
		"Content-Type":  "application/json",
		"Authorization": "Bearer " + a.Token,
		"X-User-Id":     a.UID,
		"X-Domain":      a.Host(),
		"X-Product":     "SaaS",
		"User-Agent":    userAgent,
	}
	if a.UID == "" {
		h["X-User-Id"] = InspectToken(a.Token).UID
	}
	if a.EnterpriseID != "" {
		h["X-Enterprise-Id"] = a.EnterpriseID
		h["X-Tenant-Id"] = a.EnterpriseID
	}
	return h
}

type httpResult struct {
	Status int
	Body   map[string]any
	Text   string
}

func post(ctx context.Context, url string, headers map[string]string, body string) (*httpResult, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader([]byte(body)))
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	client := &http.Client{Timeout: 30 * time.Second}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	out := &httpResult{Status: res.StatusCode, Text: string(data)}
	var m map[string]any
	if json.Unmarshal(data, &m) == nil {
		out.Body = m
	}
	return out, nil
}

func (a *Account) post(ctx context.Context, path string) (*httpResult, error) {
	return post(ctx, "https://"+a.Host()+path, a.headers(), "{}")
}

func (a *Account) postWeb(ctx context.Context, path string) (*httpResult, error) {
	h := a.headers()
	h["X-Client-Platform"] = "web"
	return post(ctx, "https://"+a.Host()+path, h, "{}")
}

func jget(m map[string]any, key string) map[string]any {
	if m == nil {
		return nil
	}
	if v, ok := m[key].(map[string]any); ok {
		return v
	}
	return nil
}

func jgeta(m map[string]any, key string) []any {
	if m == nil {
		return nil
	}
	if v, ok := m[key].([]any); ok {
		return v
	}
	return nil
}

func jstr(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}

func jnum(m map[string]any, keys ...string) float64 {
	for _, k := range keys {
		if m == nil {
			continue
		}
		if v, ok := m[k].(float64); ok {
			return v
		}
	}
	return 0
}

// ─── Token 刷新 ───

// RefreshedToken 刷新结果。
type RefreshedToken struct {
	Token            string `json:"token"`
	RefreshToken     string `json:"refresh_token"`
	ExpiresAt        string `json:"expires_at"`
	RefreshExpiresAt string `json:"refresh_expires_at,omitempty"`
}

// ErrAuthInvalid 凭据链已被服务端作废（只能重新登录）。
var ErrAuthInvalid = fmt.Errorf("登录已失效，请在 WorkBuddy 客户端重新登录该账号后，重新本机导入")

// Refresh 换新 token。国内版先打 auth 域，失败退 copilot.tencent.com（对齐 JS）。
func (a *Account) Refresh(ctx context.Context) (*RefreshedToken, error) {
	if a.RefreshToken == "" {
		return nil, fmt.Errorf("没有 refreshToken，无法刷新，请重新导入该账号")
	}
	hosts := []string{a.Host()}
	if a.Provider == ProviderCN {
		has := false
		for _, h := range hosts {
			if h == refreshHostCN2 {
				has = true
			}
		}
		if !has {
			hosts = append(hosts, refreshHostCN2)
		}
	}
	var lastErr error
	for _, host := range hosts {
		h := map[string]string{
			"Content-Type":          "application/json",
			"Accept":                "application/json",
			"User-Agent":            userAgent,
			"X-Requested-With":      "XMLHttpRequest",
			"X-Refresh-Token":       a.RefreshToken,
			"X-Auth-Refresh-Source": "plugin",
			"X-Product":             "SaaS",
		}
		if host == refreshHostCN2 {
			h["X-Domain"] = refreshHostCN2
		} else {
			h["X-Domain"] = a.Host()
		}
		if a.EnterpriseID != "" {
			h["X-Enterprise-Id"] = a.EnterpriseID
		}
		res, err := post(ctx, "https://"+host+"/v2/plugin/auth/token/refresh", h, "{}")
		if err != nil {
			lastErr = err
			continue
		}
		code := jnum(res.Body, "code")
		if res.Status >= 200 && res.Status < 300 && code == 0 {
			d := jget(res.Body, "data")
			if d == nil || jstr(d, "accessToken") == "" {
				lastErr = fmt.Errorf("刷新响应缺少 accessToken")
				continue
			}
			now := time.Now()
			out := &RefreshedToken{
				Token:        jstr(d, "accessToken"),
				RefreshToken: orDefault(jstr(d, "refreshToken"), a.RefreshToken),
			}
			if expIn := jnum(d, "expiresIn"); expIn > 0 {
				out.ExpiresAt = now.Add(time.Duration(expIn) * time.Second).UTC().Format(time.RFC3339)
			} else {
				out.ExpiresAt = InspectToken(out.Token).ExpiresAt
			}
			if reExpIn := jnum(d, "refreshExpiresIn"); reExpIn > 0 {
				out.RefreshExpiresAt = now.Add(time.Duration(reExpIn) * time.Second).UTC().Format(time.RFC3339)
			}
			return out, nil
		}
		msg := jstr(res.Body, "msg")
		if res.Status == 401 || msg == "12153" || authInvalidRe.MatchString(msg) {
			return nil, ErrAuthInvalid
		}
		lastErr = fmt.Errorf("刷新失败：HTTP %d %s", res.Status, strings.TrimSpace(msg))
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("刷新失败")
	}
	return nil, lastErr
}

var authInvalidRe = regexp.MustCompile(`(?i)refresh token is invalid`)

// ─── 签到 ───

// CheckinResult 签到结果（status: checked-in / already / no-activity / failed / auth）。
type CheckinResult struct {
	Status        string  `json:"status"`
	Message       string  `json:"message"`
	ClaimedAmount float64 `json:"claimed_amount"`
	StreakDays    float64 `json:"streak_days"`
	AuthDead      bool    `json:"auth_dead,omitempty"`
}

var alreadyRe = regexp.MustCompile(`已签到|签到过|重复签到|already|repeat`)

// Checkin 每日签到：先查状态（已签不重复打），未签才 claim。
func (a *Account) Checkin(ctx context.Context) *CheckinResult {
	// 1) 状态
	st, err := a.post(ctx, "/v2/billing/meter/checkin-activity-status")
	if err != nil {
		return &CheckinResult{Status: "failed", Message: "网络错误：" + err.Error()}
	}
	if st.Status == 401 {
		return &CheckinResult{Status: "token_expired", Message: "鉴权失败（401），token 已失效", AuthDead: true}
	}
	var sd map[string]any
	if st.Status == 200 && jnum(st.Body, "code") == 0 {
		sd = jget(st.Body, "data")
	}
	streakDays := jnum(sd, "streak_days")
	if sd != nil {
		checked, _ := sd["today_checked_in"].(bool)
		checked2, _ := sd["checked_in"].(bool)
		if checked || checked2 {
			return &CheckinResult{Status: "already", Message: fmt.Sprintf("今日已签（连签 %.0f 天）", streakDays), StreakDays: streakDays}
		}
	}
	// 2) 签到
	r, err := a.post(ctx, "/v2/billing/meter/daily-checkin")
	if err != nil {
		return &CheckinResult{Status: "failed", Message: "网络错误：" + err.Error()}
	}
	code := jnum(r.Body, "code")
	if code == 0 && r.Body["error_code"] == nil {
		code = 0
	}
	// code 可能是数字或字符串，统一读取
	rawCode := codeText(r.Body)
	msg := orDefault(jstr(r.Body, "msg"), jstr(r.Body, "message"))
	if r.Status >= 200 && r.Status < 300 && rawCode == "0" {
		d := jget(r.Body, "data")
		amount := jnum(d, "credit", "today_credit", "daily_credit")
		if amount == 0 && sd != nil {
			amount = jnum(sd, "today_credit", "daily_credit")
		}
		return &CheckinResult{
			Status: "checked-in", ClaimedAmount: amount, StreakDays: streakDays + 1,
			Message: fmt.Sprintf("签到成功（连签 %.0f 天）", streakDays+1),
		}
	}
	if (r.Status == 400 || (r.Status == 200 && rawCode != "0")) && (rawCode == "10001" || alreadyRe.MatchString(msg)) {
		return &CheckinResult{Status: "already", Message: "今日已签", StreakDays: streakDays}
	}
	if r.Status == 404 {
		return &CheckinResult{Status: "no-activity", Message: a.Host() + " 暂无签到活动（接口 404）"}
	}
	return &CheckinResult{Status: "failed", Message: fmt.Sprintf("签到失败：HTTP %d %s", r.Status, firstNonEmpty(msg, cutStr(r.Text, 120)))}
}

func codeText(m map[string]any) string {
	if m == nil {
		return ""
	}
	if v, ok := m["code"]; ok {
		switch t := v.(type) {
		case float64:
			return trimNum(t)
		case string:
			return t
		}
	}
	if v, ok := m["error_code"]; ok {
		switch t := v.(type) {
		case float64:
			return trimNum(t)
		case string:
			return t
		}
	}
	return ""
}

func trimNum(f float64) string {
	if f == float64(int64(f)) {
		return fmt.Sprintf("%d", int64(f))
	}
	return fmt.Sprintf("%v", f)
}

// ─── 额度（积分包） ───

// QuotaPart 一个积分包。
type QuotaPart struct {
	Name      string  `json:"name"`
	Total     float64 `json:"total"`
	Used      float64 `json:"used"`
	Remaining float64 `json:"remaining"`
	ExpiresAt string  `json:"expires_at,omitempty"`
	Recurring bool    `json:"recurring"`
}

// Quota 额度汇总。
type Quota struct {
	Total     float64     `json:"total"`
	Used      float64     `json:"used"`
	Remaining float64     `json:"remaining"`
	Parts     []QuotaPart `json:"parts"`
}

// Quota 查积分包（get-user-resource）。401/403/业务失败返回错误。
func (a *Account) Quota(ctx context.Context) (*Quota, error) {
	r, err := a.post(ctx, "/v2/billing/meter/get-user-resource")
	if err != nil {
		return nil, err
	}
	if r.Status == 401 || r.Status == 403 {
		return nil, fmt.Errorf("鉴权失败 (HTTP %d)，token 可能已过期", r.Status)
	}
	if r.Status != 200 || jnum(r.Body, "code") != 0 {
		return nil, fmt.Errorf("积分查询失败：HTTP %d %s", r.Status, strings.TrimSpace(jstr(r.Body, "msg")))
	}
	data := jget(r.Body, "data")
	resp := jget(data, "Response")
	respData := jget(resp, "Data")
	list := jgeta(respData, "Accounts")
	var parts []QuotaPart
	now := time.Now()
	for _, it := range list {
		pk, ok := it.(map[string]any)
		if !ok {
			continue
		}
		cycleEnd := toIso(jany(pk, "CycleEndTime"))
		deductEnd := toIso(jany(pk, "DeductionEndTime"))
		recurring := false
		if cycleEnd != "" && deductEnd != "" {
			ce, e1 := time.Parse(time.RFC3339, cycleEnd)
			de, e2 := time.Parse(time.RFC3339, deductEnd)
			recurring = e1 == nil && e2 == nil && de.Sub(ce) > 48*time.Hour
		}
		var total, used, remaining float64
		if recurring {
			total = numPk(pk, "CycleCapacitySizePrecise", "CycleCapacitySize")
			used = numPk(pk, "CycleCapacityUsedPrecise", "CycleCapacityUsed")
			remaining = numPk(pk, "CycleCapacityRemainPrecise", "CycleCapacityRemain")
		} else {
			total = numPk(pk, "CapacitySizePrecise", "CapacitySize")
			used = numPk(pk, "CapacityUsedPrecise", "CapacityUsed")
			remaining = numPk(pk, "CapacityRemainPrecise", "CapacityRemain")
		}
		exp := cycleEnd
		if !recurring && deductEnd != "" {
			exp = deductEnd
		}
		parts = append(parts, QuotaPart{
			Name:  orDefault(firstNonEmpty(jstr(pk, "PackageName"), jstr(pk, "SubProductName")), "积分包"),
			Total: total, Used: used, Remaining: remaining,
			ExpiresAt: exp, Recurring: recurring,
		})
	}
	// 过滤：total>0 且未过期（对齐 JS filter）
	var keep []QuotaPart
	for _, p := range parts {
		if p.Total <= 0 {
			continue
		}
		if p.ExpiresAt != "" {
			if t, err := time.Parse(time.RFC3339, p.ExpiresAt); err == nil && !t.After(now) {
				continue
			}
		}
		keep = append(keep, p)
	}
	sortQuotaParts(keep)
	q := &Quota{Parts: keep}
	for _, p := range keep {
		q.Total += p.Total
		q.Used += p.Used
		q.Remaining += p.Remaining
	}
	q.Total = round2(q.Total)
	q.Used = round2(q.Used)
	q.Remaining = round2(q.Remaining)
	return q, nil
}

func numPk(m map[string]any, keys ...string) float64 {
	for _, k := range keys {
		if v, ok := m[k].(float64); ok {
			return v
		}
	}
	return 0
}

func jany(m map[string]any, key string) any {
	if m == nil {
		return nil
	}
	return m[key]
}

var refillGap = 48 * time.Hour

func toIso(v any) string {
	if v == nil {
		return ""
	}
	switch t := v.(type) {
	case float64:
		n := int64(t)
		if n <= 0 {
			return ""
		}
		if n < 1e12 {
			n *= 1000
		}
		return time.UnixMilli(n).UTC().Format(time.RFC3339)
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return ""
		}
		if n, err := jsonNumber(s); err == nil {
			return toIso(n)
		}
		if !strings.Contains(s, "+") && !strings.HasSuffix(s, "Z") {
			s += "+08:00"
		}
		if parsed, err := time.Parse(time.RFC3339, strings.Replace(s, " ", "T", 1)); err == nil {
			return parsed.UTC().Format(time.RFC3339)
		}
	}
	return ""
}

func jsonNumber(s string) (float64, error) {
	var f float64
	_, err := fmt.Sscanf(strings.TrimSpace(s), "%f", &f)
	return f, err
}

func sortQuotaParts(ps []QuotaPart) {
	for i := 1; i < len(ps); i++ {
		for j := i; j > 0; j-- {
			a, b := ps[j-1], ps[j]
			ab := 0
			bb := 0
			if a.Remaining > 0 {
				ab = 1
			}
			if b.Remaining > 0 {
				bb = 1
			}
			if bb > ab || (bb == ab && a.ExpiresAt > b.ExpiresAt) {
				ps[j-1], ps[j] = ps[j], ps[j-1]
			} else {
				break
			}
		}
	}
}

func round2(n float64) float64 {
	return float64(int64(n*100+0.5)) / 100
}

// ─── 网页临时活动（额外补偿 / 首月赠礼） ───

// ActivityKind 活动类型。
type ActivityKind struct {
	Key        string `json:"kind"`
	Label      string `json:"label"`
	StatusPath string `json:"-"`
	ClaimPath  string `json:"-"`
}

var wbActivities = []ActivityKind{
	{Key: "compensation", Label: "额外补偿", StatusPath: "/billing/meter/compensation-status", ClaimPath: "/billing/meter/claim-compensation"},
	{Key: "gift", Label: "首月赠礼", StatusPath: "/billing/meter/check-gift-claimed", ClaimPath: "/billing/meter/claim-gift"},
}

// Activity 活动状态。
type Activity struct {
	Kind      string  `json:"kind"`
	Label     string  `json:"label"`
	Active    bool    `json:"active"`
	Claimed   bool    `json:"claimed"`
	CreditNum float64 `json:"credit_num"`
	EndTime   string  `json:"end_time,omitempty"`
	Claimable bool    `json:"claimable"`
	Error     string  `json:"error,omitempty"`
}

// Activities 查询全部临时活动状态（fail-soft：单项失败不阻断其余）。
func (a *Account) Activities(ctx context.Context) []Activity {
	var out []Activity
	for _, spec := range wbActivities {
		act := Activity{Kind: spec.Key, Label: spec.Label}
		r, err := a.postWeb(ctx, spec.StatusPath)
		if err != nil {
			act.Error = "网络错误：" + err.Error()
			out = append(out, act)
			continue
		}
		if r.Status == 401 || r.Status == 403 {
			act.Error = fmt.Sprintf("鉴权失败（HTTP %d），token 已失效", r.Status)
			out = append(out, act)
			continue
		}
		if r.Status != 200 || jnum(r.Body, "code") != 0 {
			act.Error = orDefault(jstr(r.Body, "msg"), fmt.Sprintf("状态查询失败：HTTP %d", r.Status))
			out = append(out, act)
			continue
		}
		d := jget(r.Body, "data")
		act.Active, _ = d["active"].(bool)
		act.Claimed, _ = d["claimed"].(bool)
		act.CreditNum = jnum(d, "credit_num")
		act.EndTime = jstr(d, "end_time")
		act.Claimable = act.Active && !act.Claimed
		out = append(out, act)
	}
	return out
}

// ClaimActivity 领取某活动（幂等：先查状态，未领且 active 才真领）。
func (a *Account) ClaimActivity(ctx context.Context, kind string) *CheckinResult {
	var spec *ActivityKind
	for i := range wbActivities {
		if wbActivities[i].Key == kind {
			spec = &wbActivities[i]
			break
		}
	}
	if spec == nil {
		return &CheckinResult{Status: "failed", Message: "未知活动 " + kind}
	}
	st, err := a.postWeb(ctx, spec.StatusPath)
	if err != nil {
		return &CheckinResult{Status: "failed", Message: "网络错误：" + err.Error()}
	}
	if st.Status == 401 || st.Status == 403 {
		return &CheckinResult{Status: "failed", Message: fmt.Sprintf("鉴权失败（HTTP %d），token 已失效", st.Status), AuthDead: true}
	}
	if st.Status != 200 || jnum(st.Body, "code") != 0 {
		return &CheckinResult{Status: "failed", Message: orDefault(jstr(st.Body, "msg"), fmt.Sprintf("状态查询失败：HTTP %d", st.Status))}
	}
	d := jget(st.Body, "data")
	creditNum := jnum(d, "credit_num")
	active, _ := d["active"].(bool)
	claimed, _ := d["claimed"].(bool)
	if !active {
		return &CheckinResult{Status: "no-activity", Message: spec.Label + "：活动未开启"}
	}
	if claimed {
		return &CheckinResult{Status: "already", Message: spec.Label + "：已领取"}
	}
	r, err := a.postWeb(ctx, spec.ClaimPath)
	if err != nil {
		return &CheckinResult{Status: "failed", Message: "网络错误：" + err.Error()}
	}
	if r.Status == 401 || r.Status == 403 {
		return &CheckinResult{Status: "failed", Message: fmt.Sprintf("鉴权失败（HTTP %d），token 已失效", r.Status), AuthDead: true}
	}
	rawCode := codeText(r.Body)
	msg := orDefault(jstr(r.Body, "msg"), jstr(r.Body, "message"))
	if r.Status >= 200 && r.Status < 300 && rawCode == "0" {
		return &CheckinResult{Status: "checked-in", ClaimedAmount: creditNum, Message: spec.Label + "领取成功"}
	}
	if alreadyRepeatRe.MatchString(msg) {
		return &CheckinResult{Status: "already", Message: spec.Label + "：" + msg}
	}
	return &CheckinResult{Status: "failed", Message: fmt.Sprintf("%s领取失败：HTTP %d %s", spec.Label, r.Status, firstNonEmpty(msg, cutStr(r.Text, 120)))}
}

var alreadyRepeatRe = regexp.MustCompile(`已领取|already|repeat|重复`)

// ─── 工具 ───

func orDefault(v, def string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return def
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func cutStr(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}
