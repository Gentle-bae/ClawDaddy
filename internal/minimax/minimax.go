// Package minimax MiniMax Code 产品线（CreditDaddy minimaxClient.js / minimaxLocal.js 移植）。
//
// 官方端点：
//
//	GET  https://agent.minimax.cn/matrix/api/v1/user/profile
//	POST https://agent.minimax.cn/matrix/api/v1/commerce/get_membership_info
//	GET  https://agent.minimax.cn/minimax-cloud/api/v1/signin/status?timezone_offset=28800&is_desktop=1&client=desktop
//	POST https://agent.minimax.cn/minimax-cloud/api/v1/signin/claim?...
//	POST https://account.minimax.cn/oauth2/token   （refresh_token 单次轮换）
//
// 本机凭据：~/.minimax/auth/prod/cn/mcode-public/auth.json 的 records{key→{accessToken,refreshToken,...}}
package minimax

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	agentBase   = "https://agent.minimax.cn"
	accountBase = "https://account.minimax.cn"
)

// Profile 用户资料。
type Profile struct {
	UserID string `json:"user_id"`
	Name   string `json:"name"`
	Email  string `json:"email"`
}

func authHeaders(token string) map[string]string {
	t := strings.TrimSpace(token)
	if !strings.HasPrefix(t, "Bearer ") {
		t = "Bearer " + t
	}
	return map[string]string{"Authorization": t, "Accept": "application/json"}
}

func doJSON(ctx context.Context, method, url string, headers map[string]string, body string) (int, map[string]any, error) {
	// 部分网络环境下 agent.minimax.cn 会对无 UA 的连接直接断开（EOF）：
	// 带常规 UA + 失败重试一次，提升弱网可用性。
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		code, m, err := doJSONOnce(ctx, method, url, headers, body)
		if err == nil {
			return code, m, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return 0, nil, err
		}
	}
	return 0, nil, lastErr
}

func doJSONOnce(ctx context.Context, method, url string, headers map[string]string, body string) (int, map[string]any, error) {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) MiniMaxCode/1.0 (ClawDaddy)")
	req.Header.Set("Accept", "application/json, text/plain, */*")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if body != "" && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{Timeout: 30 * time.Second}
	res, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return res.StatusCode, nil, err
	}
	var m map[string]any
	if json.Unmarshal(data, &m) == nil {
		return res.StatusCode, m, nil
	}
	return res.StatusCode, nil, nil
}

func baseRespErr(m map[string]any, what string) error {
	if m == nil {
		return fmt.Errorf("%s失败：响应无法解析", what)
	}
	br, _ := m["base_resp"].(map[string]any)
	if br == nil {
		return nil
	}
	code, _ := br["status_code"].(float64)
	if code != 0 {
		msg, _ := br["status_msg"].(string)
		return fmt.Errorf("%s错误：%s", what, firstNonEmpty(msg, fmt.Sprintf("status_code %v", code)))
	}
	return nil
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// FetchProfile 用户资料（401 → ErrAuth）。
var ErrAuth = fmt.Errorf("MiniMax 登录凭据已失效 (401)")

func FetchProfile(ctx context.Context, token string) (*Profile, error) {
	st, m, err := doJSON(ctx, "GET", agentBase+"/matrix/api/v1/user/profile", authHeaders(token), "")
	if err != nil {
		return nil, err
	}
	if st == 401 {
		return nil, ErrAuth
	}
	if st != 200 {
		return nil, fmt.Errorf("获取 MiniMax 用户信息失败: HTTP %d", st)
	}
	if err := baseRespErr(m, "MiniMax 用户信息"); err != nil {
		return nil, err
	}
	p := &Profile{}
	if d, ok := m["user_id"].(float64); ok {
		p.UserID = fmt.Sprintf("%v", int64(d))
	} else if s, ok := m["user_id"].(string); ok {
		p.UserID = s
	}
	if s, ok := m["user_name"].(string); ok {
		p.Name = s
	}
	if s, ok := m["email"].(string); ok {
		p.Email = s
	}
	return p, nil
}

// Quota 额度汇总。
type Quota struct {
	Total     float64     `json:"total"`
	Remaining float64     `json:"remaining"`
	Plan      string      `json:"plan,omitempty"`
	PlanExpAt string      `json:"plan_expires_at,omitempty"`
	Parts     []QuotaPart `json:"parts"`
}

// QuotaPart 积分构成。
type QuotaPart struct {
	Name      string  `json:"name"`
	Total     float64 `json:"total"`
	Used      float64 `json:"used"`
	Remaining float64 `json:"remaining"`
	Recurring bool    `json:"recurring"`
	Unit      string  `json:"unit"`
}

func num(m map[string]any, path ...string) float64 {
	cur := m
	for i, k := range path {
		if i == len(path)-1 {
			if v, ok := cur[k].(float64); ok {
				return v
			}
			return 0
		}
		if next, ok := cur[k].(map[string]any); ok {
			cur = next
		} else {
			return 0
		}
	}
	return 0
}

func str(m map[string]any, key string) string {
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}

// FetchQuota 会员额度（get_membership_info）。
func FetchQuota(ctx context.Context, token string) (*Quota, error) {
	st, m, err := doJSON(ctx, "POST", agentBase+"/matrix/api/v1/commerce/get_membership_info", authHeaders(token), "{}")
	if err != nil {
		return nil, err
	}
	if st == 401 {
		return nil, ErrAuth
	}
	if st != 200 {
		return nil, fmt.Errorf("获取 MiniMax 额度失败: HTTP %d", st)
	}
	if err := baseRespErr(m, "MiniMax 额度"); err != nil {
		return nil, err
	}
	total := num(m, "op_credit_summary", "total_remaining_amount")
	if total == 0 {
		total = num(m, "total_remains_credit")
	}
	free := num(m, "op_credit_summary", "free_remaining_amount")
	purchased := num(m, "op_credit_summary", "purchased_remaining_amount")
	q := &Quota{Total: total, Remaining: total}
	if free > 0 {
		q.Parts = append(q.Parts, QuotaPart{Name: "免费/活动积分", Total: free, Remaining: free, Recurring: true, Unit: "积分"})
	}
	if purchased > 0 {
		q.Parts = append(q.Parts, QuotaPart{Name: "购买积分", Total: purchased, Remaining: purchased, Recurring: false, Unit: "积分"})
	}
	if len(q.Parts) == 0 {
		q.Parts = append(q.Parts, QuotaPart{Name: "积分", Total: total, Remaining: total, Recurring: true, Unit: "积分"})
	}
	plan := str(m, "plan_name")
	if plan == "" {
		if pro, _ := m["is_pro_builder"].(bool); pro {
			plan = "Pro"
		} else {
			plan = "免费版"
		}
	}
	q.Plan = plan
	if ms := num(m, "expires_at"); ms > 0 {
		q.PlanExpAt = time.UnixMilli(int64(ms)).UTC().Format(time.RFC3339)
	}
	return q, nil
}

// SigninStatus 签到状态读数。
type SigninStatus struct {
	CheckedToday bool    `json:"checked_today"`
	StreakDays   float64 `json:"streak_days"`
	Points       float64 `json:"points"`
	BonusPoints  float64 `json:"bonus_points"`
}

const signinQS = "?timezone_offset=28800&is_desktop=1&client=desktop"

func findToday(m map[string]any) map[string]any {
	d, _ := m["data"].(map[string]any)
	days, _ := d["days"].([]any)
	for _, it := range days {
		if day, ok := it.(map[string]any); ok {
			if today, _ := day["is_today"].(bool); today {
				return day
			}
		}
	}
	return nil
}

// FetchSigninStatus 只查签到状态（不打 claim）。
func FetchSigninStatus(ctx context.Context, token string) (*SigninStatus, error) {
	st, m, err := doJSON(ctx, "GET", agentBase+"/minimax-cloud/api/v1/signin/status"+signinQS, authHeaders(token), "")
	if err != nil {
		return nil, err
	}
	if st == 401 {
		return nil, ErrAuth
	}
	if st != 200 {
		return nil, fmt.Errorf("查询签到状态失败: HTTP %d", st)
	}
	if err := baseRespErr(m, "签到状态"); err != nil {
		return nil, err
	}
	today := findToday(m)
	if today == nil {
		return nil, nil
	}
	out := &SigninStatus{
		StreakDays:  num(today, "day_no"),
		Points:      num(today, "points"),
		BonusPoints: num(today, "bonus_points"),
	}
	if s, _ := today["status"].(float64); s == 3 {
		out.CheckedToday = true
	}
	return out, nil
}

// CheckinResult 签到结果。
type CheckinResult struct {
	Status     string  `json:"status"` // checked-in / already / failed
	Message    string  `json:"message"`
	Amount     float64 `json:"amount"`
	StreakDays float64 `json:"streak_days"`
}

// Checkin 每日签到（status → claim；claim_result 2 = 重复）。
func Checkin(ctx context.Context, token string) (*CheckinResult, error) {
	st, m, err := doJSON(ctx, "GET", agentBase+"/minimax-cloud/api/v1/signin/status"+signinQS, authHeaders(token), "")
	if err != nil {
		return nil, err
	}
	if st == 401 {
		return nil, ErrAuth
	}
	if st != 200 {
		return nil, fmt.Errorf("查询签到状态失败: HTTP %d", st)
	}
	if err := baseRespErr(m, "签到状态"); err != nil {
		return nil, err
	}
	today := findToday(m)
	if today != nil {
		if s, _ := today["status"].(float64); s == 3 {
			pts := num(today, "points") + num(today, "bonus_points")
			return &CheckinResult{
				Status: "already", Amount: pts, StreakDays: num(today, "day_no"),
				Message: fmt.Sprintf("今日第 %.0f 天已签到（%.0f + %.0f 积分）", num(today, "day_no"), num(today, "points"), num(today, "bonus_points")),
			}, nil
		}
	}
	cst, cm, err := doJSON(ctx, "POST", agentBase+"/minimax-cloud/api/v1/signin/claim"+signinQS, authHeaders(token), "")
	if err != nil {
		return nil, err
	}
	if cst == 401 {
		return nil, ErrAuth
	}
	if cst != 200 {
		return nil, fmt.Errorf("签到领取失败: HTTP %d", cst)
	}
	if err := baseRespErr(cm, "签到领取"); err != nil {
		return nil, err
	}
	d, _ := cm["data"].(map[string]any)
	claimResult := num(d, "claim_result")
	pts := num(d, "points")
	dayNo := num(d, "day_no")
	var todayBase float64
	if today != nil {
		todayBase = num(today, "points") + num(today, "bonus_points")
	}
	if pts == 0 {
		pts = todayBase
	}
	if dayNo == 0 && today != nil {
		dayNo = num(today, "day_no")
	}
	if claimResult == 2 {
		return &CheckinResult{Status: "already", Amount: pts, StreakDays: dayNo, Message: fmt.Sprintf("今日已领取（+%.0f 积分）", pts)}, nil
	}
	return &CheckinResult{
		Status: "checked-in", Amount: pts, StreakDays: dayNo,
		Message: fmt.Sprintf("签到成功第 %.0f 天（+%.0f 积分）", firstNum(dayNo, 1), pts),
	}, nil
}

func firstNum(a, b float64) float64 {
	if a != 0 {
		return a
	}
	return b
}

// ─── Token 刷新（oauth2，单次轮换） ───

// Refreshed 刷新结果。
type Refreshed struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresAt    string `json:"expires_at"`
}

// ErrRefreshAuth 刷新凭据已作废（invalid_grant）。
var ErrRefreshAuth = fmt.Errorf("MiniMax refreshToken 已失效（invalid_grant），请在客户端重新登录后重新导入")

// Refresh 刷新 token（严格单次轮换：调用方必须立刻持久化）。
func Refresh(ctx context.Context, refreshToken string) (*Refreshed, error) {
	if strings.TrimSpace(refreshToken) == "" {
		return nil, fmt.Errorf("缺少 refreshToken")
	}
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)
	form.Set("client_id", "mcode-public")
	form.Set("scope", "agent.default")
	form.Set("audience", "agent-backend")
	req, err := http.NewRequestWithContext(ctx, "POST", accountBase+"/oauth2/token",
		strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: 30 * time.Second}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode == 400 || res.StatusCode == 401 {
		return nil, ErrRefreshAuth
	}
	if res.StatusCode >= 400 {
		return nil, fmt.Errorf("MiniMax token 刷新失败: HTTP %d %s", res.StatusCode, cut(string(data), 120))
	}
	var m map[string]any
	if json.Unmarshal(data, &m) != nil {
		return nil, fmt.Errorf("MiniMax token 刷新未返回 access_token")
	}
	access, _ := m["access_token"].(string)
	if access == "" {
		return nil, fmt.Errorf("MiniMax token 刷新未返回 access_token")
	}
	out := &Refreshed{AccessToken: access, RefreshToken: refreshToken}
	if rt, ok := m["refresh_token"].(string); ok && rt != "" {
		out.RefreshToken = rt
	}
	if expIn := num(m, "expires_in"); expIn > 0 {
		out.ExpiresAt = time.Now().Add(time.Duration(expIn) * time.Second).UTC().Format(time.RFC3339)
	}
	return out, nil
}

func cut(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

// ─── 本机凭据（~/.minimax） ───

// Home MiniMax 配置目录。
func Home() string {
	if v := strings.TrimSpace(os.Getenv("MINIMAX_HOME")); v != "" {
		return v
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".minimax")
}

// IsExpiredToken token 是否临期（5 分钟 skew）。
func IsExpiredToken(expiresAt string) bool {
	if expiresAt == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, expiresAt)
	if err != nil {
		return false
	}
	return t.Add(-5 * time.Minute).Before(time.Now())
}

// AuthPath auth.json 路径。
func AuthPath() string {
	return filepath.Join(Home(), "auth", "prod", "cn", "mcode-public", "auth.json")
}

// LocalRecord 本机一条凭据记录。
type LocalRecord struct {
	RecordKey    string
	AccessToken  string
	RefreshToken string
	ExpiresAt    string
	Subject      string
	ClientID     string
}

// ReadLocal 读本机 auth.json 的当前登录 record（客户端同一时刻只登录一个账号）。
func ReadLocal() (*LocalRecord, error) {
	return ReadRecordFile(AuthPath())
}

// AlignResult 刷新前对齐的结果。
type AlignResult struct {
	AccessToken  string
	RefreshToken string
	ExpiresAt    string
	Changed      bool
	Skipped      string // 非空 = 跳过原因（诊断用）
}

// AlignFromLocal 刷新前对齐（CreditDaddy alignMiniMaxFromLocal 移植）。
//
// 背景：refreshToken 是轮换式一次性的，本机客户端会独立刷新（auth.json 的 generation
// 随之累加）。账号库里的快照可能早被服务端作废，直接拿去刷会 invalid_grant。
// 带 authRecordKey 的本机导入账号在刷新前重读该 record 的最新凭据。
//
// 归属校验（防链顶掉，必须）：record 属于本机客户端"当前登录"的那个账号；
// 若 record 的 subject 与账号 UID 对不上，说明不是同一条链，绝不能拿去刷
// ——否则两条账号互相消费对方的 refreshToken，必然一起作废。
func AlignFromLocal(accountUID, accountRefreshToken, authRecordKey string) AlignResult {
	if authRecordKey == "" {
		return AlignResult{Skipped: "无 authRecordKey（独立链，跳过对齐）"}
	}
	rec, err := ReadLocal()
	if err != nil {
		return AlignResult{Skipped: "本机凭据不可读：" + err.Error()}
	}
	// authRecordKey 必须命中当前 record（本机客户端同时只有一条当前链）
	if rec.RecordKey != authRecordKey {
		return AlignResult{Skipped: "本机客户端当前登录的不是该账号（recordKey 不匹配），跳过对齐"}
	}
	if rec.RefreshToken == "" {
		return AlignResult{Skipped: "本机 record 无 refreshToken"}
	}
	// UID 归属校验：对不上就认定不是本账号的链（避免互相作废）
	if accountUID != "" && rec.Subject != "" && rec.Subject != accountUID {
		return AlignResult{Skipped: "本机客户端当前登录的是另一个 MiniMax 账号，跳过凭据对齐"}
	}
	changed := rec.RefreshToken != accountRefreshToken // refresh 链已轮换 → 需要对齐
	return AlignResult{
		AccessToken:  rec.AccessToken,
		RefreshToken: rec.RefreshToken,
		ExpiresAt:    rec.ExpiresAt,
		Changed:      changed,
	}
}

// ReadRecordFile 从指定 auth.json 读取当前登录 record（自选文件导入用）。
func ReadRecordFile(path string) (*LocalRecord, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("未找到 MiniMax 客户端凭据（%s）", path)
	}
	var m map[string]any
	if json.Unmarshal(data, &m) != nil {
		return nil, fmt.Errorf("MiniMax auth.json 解析失败")
	}
	records, _ := m["records"].(map[string]any)
	if records == nil {
		return nil, fmt.Errorf("MiniMax auth.json 没有 records（客户端未登录）")
	}
	// 优先取 generation 最高的（最新登录）
	var best *LocalRecord
	var bestGen float64
	for key, v := range records {
		rec, ok := v.(map[string]any)
		if !ok {
			continue
		}
		access, _ := rec["accessToken"].(string)
		if strings.TrimSpace(access) == "" {
			continue
		}
		lr := &LocalRecord{
			RecordKey:    key,
			AccessToken:  access,
			RefreshToken: str(rec, "refreshToken"),
			Subject:      firstNonEmpty(str(rec, "subject"), str(rec, "accountId")),
			ClientID:     str(rec, "clientId"),
		}
		if ms := num(rec, "expiresAtMs"); ms > 0 {
			lr.ExpiresAt = time.UnixMilli(int64(ms)).UTC().Format(time.RFC3339)
		}
		gen := num(rec, "generation")
		if best == nil || gen > bestGen {
			best, bestGen = lr, gen
		}
	}
	if best == nil {
		return nil, fmt.Errorf("MiniMax auth.json 的 records 全部为空（客户端未登录）")
	}
	return best, nil
}
