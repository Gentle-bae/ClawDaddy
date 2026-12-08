// Package doubao 豆包（doubao.com）网页会话产品线（CreditDaddy doubaoClient.js 移植）。
//
//	POST https://www.doubao.com/alice/ug/campaign/v3/detail/          任务面板（含签到状态）
//	POST https://www.doubao.com/alice/ug/campaign/landing/checkin     领取（+200 额度/天，服务端幂等）
//
// 鉴权：纯 doubao.com 会话 cookie（网页捕获线），无 a_bogus / msToken 签名。
// 参与门槛：仅个人账号（飞书企业号被排除）。
package doubao

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	detailURL     = "https://www.doubao.com/alice/ug/campaign/v3/detail/"
	checkinURL    = "https://www.doubao.com/alice/ug/campaign/landing/checkin"
	campaignGroup = "pc_incentive_task_mvp_v3"
	clientUA      = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) DoubaoDesktop/2.32.6 Chrome/147.0.7727.149 Safari/537.36"
	loginInvalid  = 710012001
)

func commonParams(uid string) url.Values {
	seed := sha256.Sum256([]byte("doubao-dev:" + orAnon(uid)))
	webID := "76"
	for _, b := range seed[:8] {
		webID += fmt.Sprintf("%d", b%10)
	}
	tea := ""
	for _, b := range seed[8:16] {
		tea += fmt.Sprintf("%d", b%10)
	}
	for len(tea) < 16 {
		tea += "7"
	}
	v := url.Values{}
	v.Set("version_code", "20800")
	v.Set("language", "zh")
	v.Set("device_platform", "web")
	v.Set("doubao_device_platform", "web")
	v.Set("aid", "497858")
	v.Set("real_aid", "497858")
	v.Set("pkg_type", "release_version")
	v.Set("pc_version", "2.32.6")
	v.Set("doubao_pc_version", "5.72.66")
	v.Set("samantha_web", "1")
	v.Set("web_platform", "desktop")
	v.Set("use-olympus-account", "1")
	v.Set("web_tab_id", "0")
	v.Set("web_id", webID)
	v.Set("tea_uuid", tea)
	v.Set("device_id", "")
	v.Set("region", "")
	v.Set("sys_region", "")
	return v
}

func orAnon(uid string) string {
	if strings.TrimSpace(uid) == "" {
		return "anonymous"
	}
	return uid
}

func postJSON(ctx context.Context, base, cookie, uid, body string) (int, map[string]any, error) {
	full := base + "?" + commonParams(uid).Encode()
	req, err := http.NewRequestWithContext(ctx, "POST", full, strings.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Cookie", cookie)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/plain, */*")
	req.Header.Set("Referer", "https://www.doubao.com/pc/agent-explore")
	req.Header.Set("Origin", "https://www.doubao.com")
	req.Header.Set("User-Agent", clientUA)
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

// Status 签到状态 + 体验额度读数。
type Status struct {
	Auth        bool    `json:"auth"`
	Code        string  `json:"code,omitempty"`
	CheckedIn   bool    `json:"checked_in"`
	StreakDays  float64 `json:"streak_days"`
	Reward      float64 `json:"reward"`
	HasTask     bool    `json:"has_task"`
	TotalAmount float64 `json:"total_amount"`
}

func numOf(m map[string]any, key string) float64 {
	if m == nil {
		return 0
	}
	if v, ok := m[key].(float64); ok {
		return v
	}
	return 0
}

func strOf(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}

// FetchStatus detail 接口一次拿全（签到状态 + 累计额度）。
func FetchStatus(ctx context.Context, cookie, uid string) (*Status, error) {
	_, body, err := postJSON(ctx, detailURL, cookie, uid, fmt.Sprintf(`{"campaign_group_code":%q}`, campaignGroup))
	if err != nil {
		return nil, err
	}
	if body == nil {
		return &Status{Auth: false, Code: "响应无法解析"}, nil
	}
	code := numOf(body, "code")
	if code == loginInvalid {
		return &Status{Auth: false, Code: fmt.Sprintf("%v", code)}, nil
	}
	out := &Status{Auth: true, Code: fmt.Sprintf("%v", code)}
	d, _ := body["data"].(map[string]any)
	if progress, ok := d["progress"].(map[string]any); ok {
		out.TotalAmount = numOf(progress, "total_amount")
	}
	tasks, _ := d["tasks"].([]any)
	for _, it := range tasks {
		t, ok := it.(map[string]any)
		if !ok || strOf(t, "task_kind") != "daily_signin" {
			continue
		}
		c, _ := t["daily_checkin"].(map[string]any)
		out.HasTask = true
		out.CheckedIn = c != nil && c["checked_in_today"] == true
		out.StreakDays = numOf(c, "continuous_days")
		if reward, ok := c["reward"].(map[string]any); ok {
			out.Reward = numOf(reward, "reward_amount")
		}
		break
	}
	return out, nil
}

// CheckinResult 签到结果。
type CheckinResult struct {
	Status  string  `json:"status"` // checked-in / already / no-activity / failed
	Message string  `json:"message"`
	Amount  float64 `json:"amount"`
}

// Checkin 每日签到（先查状态，未签才 claim；服务端幂等 idempotent:true）。
func Checkin(ctx context.Context, cookie, uid string) (*CheckinResult, error) {
	st, err := FetchStatus(ctx, cookie, uid)
	if err != nil {
		return nil, err
	}
	if !st.Auth {
		return nil, fmt.Errorf("豆包会话已失效，请重新登录捕获")
	}
	if st.CheckedIn {
		return &CheckinResult{Status: "already", Message: "今天已签到"}, nil
	}
	if !st.HasTask {
		return &CheckinResult{Status: "no-activity", Message: "当前账号无签到任务（活动可能未开放，或飞书企业账号不支持参与）"}, nil
	}
	_, body, err := postJSON(ctx, checkinURL, cookie, uid, fmt.Sprintf(`{"scene":%q}`, campaignGroup))
	if err != nil {
		return nil, err
	}
	if body == nil {
		return &CheckinResult{Status: "failed", Message: "签到接口返回无法解析"}, nil
	}
	code := numOf(body, "code")
	if code == loginInvalid {
		return nil, fmt.Errorf("豆包会话已失效，请重新登录捕获")
	}
	if code != 0 {
		msg := firstNonEmpty(strOf(body, "msg"), strOf(body, "message"), "签到失败")
		return &CheckinResult{Status: "failed", Message: fmt.Sprintf("%s（code %.0f）", msg, code)}, nil
	}
	d, _ := body["data"].(map[string]any)
	if d != nil && d["idempotent"] == true {
		return &CheckinResult{Status: "already", Message: "今天已签到（服务端幂等去重）"}, nil
	}
	amount := numOf(d, "reward_amount")
	if amount == 0 {
		amount = st.Reward
	}
	if amount == 0 {
		amount = 200
	}
	days := numOf(d, "continuous_days")
	if days == 0 {
		days = st.StreakDays + 1
	}
	return &CheckinResult{Status: "checked-in", Amount: amount, Message: fmt.Sprintf("签到成功，+%.0f 额度（连续 %.0f 天）", amount, days)}, nil
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
