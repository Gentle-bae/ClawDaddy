// Package api 实现智谱 AutoClaw / AutoGLM 云端业务接口的客户端。
//
// 协议来源：对 AutoClaw 桌面端（zwork 2.6.0，Electron）与 AutoGLM 网页端 bundle 的
// 静态逆向分析（详见 docs/ANALYSIS.md）。要点：
//   - 业务信封：{"code": <int>, "data": <obj>}，code==0 成功；410000/400000 未认证；
//   - 请求头：Authorization: Bearer <accessToken> + X-Auth-Appid/X-Auth-TimeStamp/
//     X-Auth-Sign（MD5(appId&ts&appKey)，appId=100003，appKey 为客户端内置公开常量）；
//   - 签到：GET /asset-operation/api/v1/checkin/card，POST /asset-operation/api/v1/checkin/claim
//     （body 仅 {client_request_id: <UUID>}，X-Request-ID 头；金额/连签全部服务端裁定）；
//   - 钱包：GET /agent-assetmgr/api/v2/wallets?biz_app_id=autoclaw（回退 v1 wallet-instances）；
//   - 任务：GET /agent-assetmgr/api/v1/tasks/status + POST .../identity-tasks/claim
//     （body {biz_app_id:"autoclaw", task_category:<code>, client_version, os, device_id, source_id}）；
//   - 刷新：POST /userapi/v1/refresh {refresh_token, device_id, source_id}。
//
// 所有解析均为“宽容模式”：字段缺失返回零值而不是报错，兼容服务端灰度变更。
package api

import (
	"encoding/json"
	"strconv"
)

// Envelope 业务信封。Msg 兼容 msg/message/message 两种字段名。
type Envelope struct {
	Code int             `json:"code"`
	Msg  string          `json:"-"`
	Raw  json.RawMessage `json:"-"`
}

func (e *Envelope) UnmarshalJSON(b []byte) error {
	var probe struct {
		Code  *int            `json:"code"`
		Msg   json.RawMessage `json:"msg"`
		Msg2  json.RawMessage `json:"message"`
		Data  json.RawMessage `json:"data"`
		Error json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal(b, &probe); err != nil {
		// 非 JSON 或裸数据：按 data 直接返回
		e.Raw = b
		return nil
	}
	if probe.Code != nil {
		e.Code = *probe.Code
	}
	e.Msg = jsonStr(probe.Msg)
	if e.Msg == "" {
		e.Msg = jsonStr(probe.Msg2)
	}
	// 一些错误响应把细节放在 error 字段里
	if e.Msg == "" {
		var errObj struct {
			Message string `json:"message"`
			Code    string `json:"code"`
		}
		if json.Unmarshal(probe.Error, &errObj) == nil {
			if errObj.Message != "" {
				e.Msg = errObj.Message
			}
		}
	}
	e.Raw = probe.Data
	return nil
}

// OK 是否成功。410000/400000 为未认证（桌面端 identity_gateway 语义）。
func (e *Envelope) OK() bool { return e.Code == 0 }

// Unauth 是否未认证（token 失效）。
func (e *Envelope) Unauth() bool { return e.Code == 410000 || e.Code == 400000 }

func jsonStr(b json.RawMessage) string {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		return s
	}
	return ""
}

// ─── 账号身份 ───

type Profile struct {
	UserID      string `json:"user_id"`
	Phone       string `json:"phone"` // 可能是掩码（138****5678），可能是全号
	Nickname    string `json:"nickname"`
	Email       string `json:"email"`
	AccountType string `json:"account_type"`
	IsGuest     bool   `json:"is_guest"`
}

// tolerantDecode 从任意 JSON 中按候选键宽容取值
type obj map[string]any

func decodeObj(raw json.RawMessage) obj {
	var o obj
	if json.Unmarshal(raw, &o) == nil && o != nil {
		return o
	}
	return obj{}
}

func pickStr(o obj, keys ...string) string {
	for _, k := range keys {
		if v, ok := o[k]; ok && v != nil {
			switch t := v.(type) {
			case string:
				if t != "" {
					return t
				}
			case float64:
				return strconv.FormatFloat(t, 'f', -1, 64)
			case json.Number:
				return t.String()
			case bool:
				if t {
					return "true"
				}
			}
		}
	}
	return ""
}

func pickNum(o obj, keys ...string) int64 {
	for _, k := range keys {
		if v, ok := o[k]; ok {
			switch t := v.(type) {
			case float64:
				return int64(t)
			case json.Number:
				if n, err := t.Int64(); err == nil {
					return n
				}
			case string:
				if n, err := strconv.ParseInt(t, 10, 64); err == nil {
					return n
				}
			}
		}
	}
	return 0
}

func pickBool(o obj, keys ...string) bool {
	for _, k := range keys {
		if v, ok := o[k]; ok {
			if b, ok := v.(bool); ok {
				return b
			}
		}
	}
	return false
}

func pickArr(o obj, keys ...string) []any {
	for _, k := range keys {
		if v, ok := o[k]; ok {
			if a, ok := v.([]any); ok {
				return a
			}
		}
	}
	return nil
}

func pickObj(o obj, keys ...string) obj {
	for _, k := range keys {
		if v, ok := o[k]; ok {
			if m, ok := v.(map[string]any); ok {
				return m
			}
		}
	}
	return nil
}

// ─── 钱包 ───

type Wallet struct {
	ID        string `json:"id"`
	Type      string `json:"type"` // daily / monthly / long_term / annual / campaign（wallet_scope 或 public_wallet_type）
	Name      string `json:"name"`
	Balance   int64  `json:"balance"`
	ExpiresAt string `json:"expires_at"` // ISO 或时间戳文本
	Display   bool   `json:"display"`
}

type WalletSet struct {
	Total   int64    `json:"total"`
	Wallets []Wallet `json:"wallets"`
	// 按口径聚合的视图
	Daily     int64  `json:"daily"`
	Monthly   int64  `json:"monthly"`
	LongTerm  int64  `json:"long_term"`
	Campaign  int64  `json:"campaign"`
	Expiring  int64  `json:"expiring"`   // 即将过期积分
	ExpireAt  string `json:"expire_at"`  // 最近过期时间说明
	RawSource string `json:"raw_source"` // v2 / v1（调试用）
}

func ParseWallets(raw json.RawMessage) *WalletSet {
	o := decodeObj(raw)
	ws := &WalletSet{RawSource: "v2"}
	ws.Total = pickNum(o, "total_balance", "total", "balance")
	for _, it := range pickArr(o, "wallets", "wallet_instances", "instances", "list") {
		m, ok := it.(map[string]any)
		if !ok {
			continue
		}
		w := Wallet{
			ID:        pickStr(m, "wallet_id", "id", "instance_id"),
			Type:      pickStr(m, "wallet_scope", "public_wallet_type", "wallet_type", "type", "wallet_instance_type"),
			Name:      pickStr(m, "display_name", "name", "title"),
			Balance:   pickNum(m, "balance", "amount", "balance_view"),
			ExpiresAt: pickStr(m, "expires_at", "expire_at", "expiresAt", "expired_at"),
			Display:   pickBool(m, "display", "displayed"),
		}
		if w.Balance == 0 && pickStr(m, "balance_view") != "" {
			w.Balance = pickNum(m, "balance_view")
		}
		ws.Wallets = append(ws.Wallets, w)
	}
	aggregate(ws)
	return ws
}

// ParseWalletInstances 兼容 v1 wallet-instances（结构与 v2 略异，同样宽容处理）。
func ParseWalletInstances(raw json.RawMessage) *WalletSet {
	ws := ParseWallets(raw)
	ws.RawSource = "v1"
	return ws
}

func aggregate(ws *WalletSet) {
	for _, w := range ws.Wallets {
		switch {
		case contains(w.Type, "daily"):
			ws.Daily += w.Balance
		case contains(w.Type, "month"):
			ws.Monthly += w.Balance
		case contains(w.Type, "long"):
			ws.LongTerm += w.Balance
		case contains(w.Type, "campaign", "activity", "event"):
			ws.Campaign += w.Balance
		case contains(w.Type, "annual", "year"):
			ws.LongTerm += w.Balance
		}
	}
	if ws.Total == 0 {
		for _, w := range ws.Wallets {
			ws.Total += w.Balance
		}
	}
}

func contains(s string, subs ...string) bool {
	for _, sub := range subs {
		if sub != "" && len(s) >= len(sub) && indexFold(s, sub) {
			return true
		}
	}
	return false
}

func indexFold(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if eqFold(s[i:i+len(sub)], sub) {
			return true
		}
	}
	return false
}

func eqFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if 'A' <= ca && ca <= 'Z' {
			ca += 32
		}
		if 'A' <= cb && cb <= 'Z' {
			cb += 32
		}
		if ca != cb {
			return false
		}
	}
	return true
}

// ─── 签到卡片 ───

type StreakInfo struct {
	CurrentDays int64 `json:"current_days"`
	MaxDays     int64 `json:"max_days"`
	TodayIn     bool  `json:"today_checked_in"`
	NextTarget  int64 `json:"next_target_days"`
	NextAmount  int64 `json:"next_amount"`
}

type CheckinCard struct {
	BizDate     string     `json:"biz_date"`
	Visible     bool       `json:"visible"`
	ClaimStatus string     `json:"claim_status"` // unclaimed / processing / claimed
	Claimable   int64      `json:"claimable"`
	Claimed     int64      `json:"claimed"`
	DailyAmount int64      `json:"daily_amount"`
	DailyTitle  string     `json:"daily_title"`
	Streak      StreakInfo `json:"streak"`
	EventsCount int        `json:"events_count"`
	EventsBonus int64      `json:"events_bonus"`
	Available   bool       `json:"available"` // 可领取（visible && claim_status != claimed && claimable > 0）
}

func ParseCheckinCard(raw json.RawMessage) *CheckinCard {
	o := decodeObj(raw)
	c := &CheckinCard{
		BizDate:     pickStr(o, "biz_date", "date"),
		Visible:     pickBool(o, "card_visible", "card_enabled", "visible"),
		ClaimStatus: pickStr(o, "claim_status", "status"),
		Claimable:   pickNum(o, "total_claimable_amount", "claimable_amount", "claimable"),
		Claimed:     pickNum(o, "claimed_amount", "claimed"),
	}
	if d := pickObj(o, "daily"); d != nil {
		c.DailyAmount = pickNum(d, "amount")
		c.DailyTitle = pickStr(d, "title")
		if st := pickObj(d, "streak"); st != nil {
			c.Streak.CurrentDays = pickNum(st, "current_streak_days", "projected_current_streak_days", "currentDays")
			c.Streak.MaxDays = pickNum(st, "projected_max_streak_days", "maxDays", "max_days")
			c.Streak.TodayIn = pickBool(st, "today_checked_in", "todayCheckedIn")
			// 下一个未领取的连签档位
			for _, it := range pickArr(st, "tiers") {
				m, ok := it.(map[string]any)
				if !ok || pickBool(m, "claimed") {
					continue
				}
				td := pickNum(m, "target_days")
				if td > 0 && (c.Streak.NextTarget == 0 || td < c.Streak.NextTarget) {
					c.Streak.NextTarget = td
					c.Streak.NextAmount = pickNum(m, "amount")
				}
			}
		}
	}
	for _, it := range pickArr(o, "events") {
		if m, ok := it.(map[string]any); ok {
			c.EventsCount++
			c.EventsBonus += pickNum(m, "amount")
		}
	}
	if c.ClaimStatus == "" {
		c.ClaimStatus = "unclaimed"
	}
	c.Available = c.Visible && c.ClaimStatus != "claimed" && c.Claimable > 0
	return c
}

// ─── 领取结果 ───

type ClaimItem struct {
	Source string `json:"source"` // daily / streak / event
	Title  string `json:"title"`
	Amount int64  `json:"amount"`
	Replay bool   `json:"replayed"` // 服务端幂等重放
	Status string `json:"status"`   // granted / replayed
}

type ClaimResult struct {
	Outcome string      `json:"outcome"` // success / partial_success / already_claimed / failed
	BizDate string      `json:"biz_date"`
	Amount  int64       `json:"amount"`
	Items   []ClaimItem `json:"items"`
	Message string      `json:"message"`
}

func ParseClaim(raw json.RawMessage) *ClaimResult {
	o := decodeObj(raw)
	r := &ClaimResult{
		Outcome: pickStr(o, "result", "outcome"),
		BizDate: pickStr(o, "biz_date"),
		Amount:  pickNum(o, "claimed_amount"),
	}
	for _, it := range pickArr(o, "items") {
		m, ok := it.(map[string]any)
		if !ok {
			continue
		}
		r.Items = append(r.Items, ClaimItem{
			Source: pickStr(m, "reward_source", "source"),
			Title:  pickStr(m, "title", "source_id"),
			Amount: pickNum(m, "amount"),
			Replay: pickBool(m, "replayed"),
			Status: pickStr(m, "status"),
		})
	}
	// 全部 replayed → already_claimed（对齐客户端 _mn 归类逻辑）
	if r.Outcome == "success" || r.Outcome == "partial_success" {
		all := len(r.Items) > 0
		for _, it := range r.Items {
			if !it.Replay {
				all = false
				break
			}
		}
		if all {
			r.Outcome = "already_claimed"
		}
	}
	return r
}

// ─── 任务（新手/周常任务，网页端积分页同款） ───

type PointTask struct {
	Code        string `json:"code"`
	Description string `json:"description"`
	Reward      int64  `json:"reward"`
	Completed   bool   `json:"completed"` // status == completed（仅完成态才允许领取）
	Claimed     bool   `json:"claimed"`   // 明确的已领取标记（缺失时以领取响应为准）
	Status      string `json:"status"`
	Progress    string `json:"progress"` // completed_count / threshold
}

func ParseTasksStatus(raw json.RawMessage) []*PointTask {
	o := decodeObj(raw)
	// 可能是 data.statuses / data.tasks，也可能本身就是数组
	statusMap := map[string]string{}
	for _, it := range pickArr(o, "statuses") {
		if m, ok := it.(map[string]any); ok {
			code := pickStr(m, "task_code", "code")
			statusMap[code] = pickStr(m, "status")
		}
	}
	var out []*PointTask
	appendTask := func(m map[string]any) {
		code := pickStr(m, "task_code", "code", "task_category")
		if code == "" {
			return
		}
		st := pickStr(m, "status")
		if st == "" {
			st = statusMap[code]
		}
		if st == "" {
			st = statusMap[pickStr(m, "task_category")]
		}
		t := &PointTask{
			Code:        code,
			Description: pickStr(m, "description", "title", "desc"),
			Reward:      pickNum(m, "reward_amount", "reward", "amount"),
			Status:      st,
			Completed:   st == "completed" || st == "claim",
			Claimed:     st == "claim" || st == "claimed" || pickBool(m, "already_claimed", "claimed"),
			Progress:    progressText(m),
		}
		out = append(out, t)
	}
	tasks := pickArr(o, "tasks")
	if len(tasks) == 0 {
		tasks = pickArr(o, "tasks", "list")
	}
	for _, it := range tasks {
		if m, ok := it.(map[string]any); ok {
			appendTask(m)
		}
	}
	// 只有 statuses 没有 tasks：把每个已完成状态直接落一条
	if len(tasks) == 0 {
		for code, st := range statusMap {
			out = append(out, &PointTask{Code: code, Status: st, Completed: st == "completed" || st == "claim", Claimed: st == "claim"})
		}
	}
	return out
}

func progressText(m map[string]any) string {
	done := pickNum(m, "completed_count")
	need := pickNum(m, "completion_threshold")
	if need > 0 {
		return strconv.FormatInt(done, 10) + "/" + strconv.FormatInt(need, 10)
	}
	return ""
}

// ─── 流水 ───

type LedgerEntry struct {
	ID          string `json:"id"`
	Amount      int64  `json:"amount"`
	Balance     int64  `json:"balance"`
	Description string `json:"description"`
	OccurredAt  string `json:"occurred_at"`
}

type LedgerPage struct {
	Entries   []LedgerEntry `json:"entries"`
	NextToken string        `json:"next_cursor"`
}

func ParseLedgers(raw json.RawMessage) *LedgerPage {
	o := decodeObj(raw)
	p := &LedgerPage{NextToken: pickStr(o, "next_page_token", "next_cursor", "cursor")}
	for _, it := range pickArr(o, "entries", "list", "items") {
		m, ok := it.(map[string]any)
		if !ok {
			continue
		}
		meta := pickObj(m, "metadata")
		desc := pickStr(m, "description")
		if meta != nil {
			if d := pickStr(meta, "description"); d != "" {
				desc = d
			}
		}
		p.Entries = append(p.Entries, LedgerEntry{
			ID:          pickStr(m, "id", "idempotency_key"),
			Amount:      pickNum(m, "amount"),
			Balance:     pickNum(m, "balance"),
			Description: desc,
			OccurredAt:  pickStr(m, "occurred_at", "occurredAt", "created_at"),
		})
	}
	return p
}

// ─── token 刷新 ───

type TokenPair struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in"`
}

func ParseTokenPair(raw json.RawMessage) *TokenPair {
	o := decodeObj(raw)
	return &TokenPair{
		AccessToken:  pickStr(o, "access_token", "accessToken"),
		RefreshToken: pickStr(o, "refresh_token", "refreshToken"),
		ExpiresIn:    pickNum(o, "expires_in", "expiresIn"),
	}
}
