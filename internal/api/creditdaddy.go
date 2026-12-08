package api

// ─── CreditDaddy 协议对齐增强 ───
//
// 来源：techysy/CreditDaddy src/autoclawClient.js（2026-11 实测口径）：
//   - 每日签到主路径是 task-complete（服务端幂等）：
//       GET  /autoclaw-proxy/proxy/autoclaw-task-list        （裸 data 数组）
//       POST /autoclaw-proxy/proxy/autoclaw-task-complete    {task_id:"daily_signin", source_id, device_id}
//     文档里的 /userapi/v1/user-info 实测 code:0 但不给分 —— 不再作为领取手段。
//   - 邀请（裂变）活动（反解 app.asar）：
//       GET  /agent-assetmgr/api/v1/fission-v2/status?activity_id=autoclaw_fission&business=autoclaw
//       POST /agent-assetmgr/api/v1/fission-v2/bind          {activity_id, business, invite_code}
//   - 逐实例到期台账（到期明细只在这里，wallets 把每类积分抹成一个数）：
//       GET  /agent-assetmgr/api/v1/points/expiring-instances?biz_app_id=autoclaw&window_seconds=&page_size=
//   - 国内版短信两步直登（CD 独占"小号"线）：
//       POST /userapi/v1/agent-send-code {phone}
//       POST /userapi/v1/agent-login     {phone, code(数字)}
//   - 刷新：先 /userapi/v1/refresh，业务码 400002 才退 /userapi/v1/agent-refresh。

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// DailySigninTask 每日签到任务 id（客户端硬编码）。
const DailySigninTask = "daily_signin"

// InviteActivityID / InviteBusiness 邀请活动常量（两端一致）。
const (
	InviteActivityID = "autoclaw_fission"
	InviteBusiness   = "autoclaw"
)

// RefreshFallbackCode 刷新签名失败退 agent-refresh 的业务码。
const RefreshFallbackCode = 400002

// DailyTaskResult task-complete 响应。
type DailyTaskResult struct {
	Success     bool   `json:"success"`
	AlreadyDone bool   `json:"already_done"`
	Points      int64  `json:"points"`
	Streak      int64  `json:"streak"`
	Message     string `json:"message"`
	Outcome     string `json:"outcome"` // claimed / already / failed / unauthenticated
}

// parseDailyTaskResult 解析 task-complete data。
func parseDailyTaskResult(raw []byte, env *Envelope) *DailyTaskResult {
	o := decodeObj(raw)
	r := &DailyTaskResult{
		Success:     pickBool(o, "success"),
		AlreadyDone: pickBool(o, "already_completed", "alreadyDone"),
		Points:      pickNum(o, "reward_points", "rewardPoints", "points"),
		Streak:      pickNum(o, "continuous_days", "continuousDays", "streak_days"),
		Message:     pickStr(o, "message", "msg"),
	}
	switch {
	case r.Success:
		r.Outcome = "claimed"
	case r.AlreadyDone:
		r.Outcome = "already"
	case env != nil && env.Unauth():
		r.Outcome = "unauthenticated"
		r.Message = "token 已失效"
	default:
		r.Outcome = "failed"
		if r.Message == "" && env != nil {
			r.Message = fmt.Sprintf("code=%d %s", env.Code, env.Msg)
		}
	}
	return r
}

// TaskList 任务列表（autoclaw-task-list；裸 data 数组，兼容信封）。
func (c *Client) TaskList(ctx context.Context) ([]map[string]any, *Envelope, error) {
	env, err := c.request(ctx, c.hostsFor("/autoclaw-proxy/proxy/autoclaw-task-list"), "GET",
		"/autoclaw-proxy/proxy/autoclaw-task-list", nil, nil, nil)
	if err != nil {
		return nil, env, err
	}
	if env != nil && !env.OK() {
		return nil, env, nil
	}
	raw := env.Raw
	var arr []map[string]any
	if len(raw) > 0 && raw[0] == '[' {
		if json.Unmarshal(raw, &arr) == nil {
			return arr, env, nil
		}
	}
	o := decodeObj(raw)
	list := pickArr(o, "data", "tasks", "list")
	for _, it := range list {
		if m, ok := it.(map[string]any); ok {
			arr = append(arr, m)
		}
	}
	return arr, env, nil
}

// TaskComplete 每日签到（服务端幂等）。真打一次消耗当天资格。
func (c *Client) TaskComplete(ctx context.Context, taskID string) (*DailyTaskResult, *Envelope, error) {
	if taskID == "" {
		taskID = DailySigninTask
	}
	env, err := c.request(ctx, c.hostsFor("/autoclaw-proxy/proxy/autoclaw-task-complete"), "POST",
		"/autoclaw-proxy/proxy/autoclaw-task-complete", nil,
		map[string]any{"task_id": taskID, "source_id": "autoclaw", "device_id": c.DeviceID}, nil)
	if err != nil {
		return nil, env, err
	}
	return parseDailyTaskResult(env.Raw, env), env, nil
}

// ─── 邀请（裂变） ───

// InviteInfo 邀请活动状态（归一化；缺字段为零值不猜）。
type InviteInfo struct {
	MyCode        string `json:"my_code"`
	CanShare      bool   `json:"can_share"`
	BindStatus    string `json:"bind_status"`
	CanBind       bool   `json:"can_bind"`
	InviterReward int64  `json:"inviter_reward"`
	RewardLimit   int64  `json:"reward_limit"`
	RewardedCnt   int64  `json:"rewarded_count"`
	InvitedCnt    int64  `json:"invited_count"`
	InviteeReward int64  `json:"invitee_reward"`
	ActivityOn    bool   `json:"activity_on"`
	ActivitySt    string `json:"activity_status"`
	EndsAt        string `json:"ends_at"`
}

// ParseInvite 归一化 fission-v2/status 响应（真实响应把四块内容包一层 data.status）。
func ParseInvite(raw []byte) *InviteInfo {
	o := decodeObj(raw)
	src := o
	if st := pickObj(o, "status"); st != nil {
		src = st
	}
	act := pickObj(src, "activity")
	share := pickObj(src, "share")
	bind := pickObj(src, "bind")
	stats := pickObj(src, "stats")
	return &InviteInfo{
		MyCode:        pickStr(share, "invite_code"),
		CanShare:      pickBool(share, "can_share"),
		BindStatus:    pickStr(bind, "status"),
		CanBind:       pickBool(bind, "can_bind"),
		InviterReward: pickNum(act, "bind_inviter_reward_amount"),
		RewardLimit:   firstNum(stats, "bind_reward_limit", act, "bind_inviter_reward_limit"),
		RewardedCnt:   pickNum(stats, "rewarded_bind_count"),
		InvitedCnt:    pickNum(stats, "invited_count"),
		InviteeReward: pickNum(act, "bind_invitee_reward_amount"),
		ActivityOn:    pickBool(act, "enabled"),
		ActivitySt:    pickStr(act, "status"),
		EndsAt:        pickStr(act, "ends_at"),
	}
}

func firstNum(stats obj, key string, act obj, key2 string) int64 {
	if n := pickNum(stats, key); n != 0 {
		return n
	}
	return pickNum(act, key2)
}

// InviteStatus 邀请活动状态。
// ⚠ 上游配置 bind_inviter_reward_event="bind_and_query"：读 status 可能结算发奖，
// 只在用户打开邀请弹窗时调用，绝不挂进轮询。
func (c *Client) InviteStatus(ctx context.Context) (*InviteInfo, *Envelope, error) {
	q := url.Values{"activity_id": []string{InviteActivityID}, "business": []string{InviteBusiness}}
	env, err := c.request(ctx, c.hostsFor("/agent-assetmgr/api/v1/fission-v2/status"), "GET",
		"/agent-assetmgr/api/v1/fission-v2/status", q, nil, nil)
	if err != nil {
		return nil, env, err
	}
	if !env.OK() {
		return nil, env, nil
	}
	return ParseInvite(env.Raw), env, nil
}

// InviteBind 绑定邀请码（⚠ 有副作用：每号仅一次，成功后不可撤销）。
func (c *Client) InviteBind(ctx context.Context, code string) (*Envelope, error) {
	return c.request(ctx, c.hostsFor("/agent-assetmgr/api/v1/fission-v2/bind"), "POST",
		"/agent-assetmgr/api/v1/fission-v2/bind", nil,
		map[string]any{"activity_id": InviteActivityID, "business": InviteBusiness, "invite_code": strings.TrimSpace(code)}, nil)
}

// ─── 逐实例到期台账 ───

// ExpiringInstance 一个到期积分包。
type ExpiringInstance struct {
	WalletID  string `json:"wallet_id"`
	Balance   int64  `json:"balance"`
	ExpiresAt string `json:"expires_at"`
	Status    string `json:"status"`
}

// ExpiringInstances 逐实例到期（跟一页足够；客户端封顶 5 页）。
func (c *Client) ExpiringInstances(ctx context.Context, windowSeconds int64) ([]ExpiringInstance, error) {
	if windowSeconds <= 0 {
		windowSeconds = 366 * 86400
	}
	path := "/agent-assetmgr/api/v1/points/expiring-instances?biz_app_id=autoclaw" +
		"&window_seconds=" + fmt.Sprintf("%d", windowSeconds) + "&page_size=100"
	env, err := c.request(ctx, c.hostsFor("/agent-assetmgr/api/v1/points/expiring-instances"), "GET",
		path, nil, nil, nil)
	if err != nil {
		return nil, err
	}
	if !env.OK() {
		return nil, fmt.Errorf("expiring-instances: code=%d %s", env.Code, env.Msg)
	}
	o := decodeObj(env.Raw)
	var out []ExpiringInstance
	for _, it := range pickArr(o, "instances") {
		if m, ok := it.(map[string]any); ok {
			bal := pickNum(m, "balance")
			if bal <= 0 {
				continue
			}
			out = append(out, ExpiringInstance{
				WalletID:  pickStr(m, "wallet_id"),
				Balance:   bal,
				ExpiresAt: pickStr(m, "expires_at", "expire_at"),
				Status:    pickStr(m, "status"),
			})
		}
	}
	return out, nil
}

// ─── 签到状态台账兜底 ───

// SignedInToday 台账里今天（UTC+8）是否已有「每日签到」credit 行。
// 前缀匹配会双触发「每日签到奖励」（连签加成是另一笔），必须精确等值。
func SignedInToday(page *LedgerPage, now time.Time) bool {
	today := now.UTC().Add(8 * time.Hour).Format("2006-01-02")
	for _, e := range page.Entries {
		if e.Amount <= 0 || e.Description != "每日签到" {
			continue
		}
		if len(e.OccurredAt) >= 10 && e.OccurredAt[:10] == today {
			return true
		}
	}
	return false
}

// ─── 国内版短信两步直登 ───

// CleanCNPhone 手机号清洗（去 +86；11 位）。
func CleanCNPhone(phone string) (string, error) {
	p := strings.TrimSpace(phone)
	p = strings.TrimPrefix(strings.TrimPrefix(p, "+86"), "86")
	if len(p) != 11 || p[0] != '1' || p[1] < '3' || p[1] > '9' {
		return "", fmt.Errorf("手机号格式不正确（11 位国内号码，不带 +86）")
	}
	return p, nil
}

// SmsSendCode 第一步：下发短信验证码。
func (c *Client) SmsSendCode(ctx context.Context, phone string) error {
	p, err := CleanCNPhone(phone)
	if err != nil {
		return err
	}
	env, err := c.request(ctx, []string{HostCNPrimary}, "POST", "/userapi/v1/agent-send-code", nil,
		map[string]any{"phone": p, "source_id": "autoclaw", "device_id": c.DeviceID}, nil)
	if err != nil {
		return err
	}
	if !env.OK() {
		return fmt.Errorf("验证码下发失败（code=%d %s）", env.Code, env.Msg)
	}
	return nil
}

// SmsLogin 第二步：验证码换 token 对。code 必须是数字（字符串会被上游 400001 拒）。
func (c *Client) SmsLogin(ctx context.Context, phone, code string) (*TokenPair, *Envelope, error) {
	p, err := CleanCNPhone(phone)
	if err != nil {
		return nil, nil, err
	}
	codeVal := code
	if isAllDigits(code) {
		// 数字语义由服务端校验；我们只保证不是字符串引号问题
		codeVal = strings.TrimSpace(code)
	}
	env, err := c.request(ctx, []string{HostCNPrimary}, "POST", "/userapi/v1/agent-login", nil,
		map[string]any{"phone": p, "code": codeVal, "source_id": "autoclaw", "device_id": c.DeviceID}, nil)
	if err != nil {
		return nil, env, err
	}
	if !env.OK() {
		return nil, env, nil
	}
	return ParseTokenPair(env.Raw), env, nil
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// RefreshWithFallback 刷新：400002 时退 agent-refresh。
func (c *Client) RefreshWithFallback(ctx context.Context) (*TokenPair, *Envelope, error) {
	pair, env, err := c.Refresh(ctx)
	if err == nil && env != nil && env.Code == RefreshFallbackCode {
		env, err = c.request(ctx, c.hostsFor("/userapi/v1/agent-refresh"), "POST",
			"/userapi/v1/agent-refresh", nil,
			map[string]any{"refresh_token": c.RefreshToken, "device_id": c.DeviceID, "source_id": "autoclaw"}, nil)
		if err == nil && env.OK() {
			return ParseTokenPair(env.Raw), env, nil
		}
	}
	return pair, env, err
}
