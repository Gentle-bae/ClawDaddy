package core

import (
	"context"
	"fmt"
	"net/url"
	"runtime"
	"strings"
	"time"

	"clawdaddy/internal/store"
	"clawdaddy/internal/workbuddy"
)

// ─── 设置 ───

// GetSettings 读取设置（副本）。
func (s *Service) GetSettings() store.Settings { return s.Store.GetSettings() }

// SaveSettingsPatch 设置补丁。
type SaveSettingsPatch struct {
	AutoCheckin    *bool   `json:"auto_checkin,omitempty"`
	Mode           *string `json:"mode,omitempty"`
	DailyAt        *string `json:"daily_at,omitempty"`
	JitterMinutes  *int    `json:"jitter_minutes,omitempty"`
	IntervalMin    *int    `json:"interval_min,omitempty"`
	AutoRetry      *int    `json:"auto_retry,omitempty"`
	AutoRefreshBal *bool   `json:"auto_refresh_balance,omitempty"`
	AutoTaskClaim  *bool   `json:"auto_task_claim,omitempty"`
	OpenWebBase    *string `json:"open_web_base,omitempty"`
	RunAtLogin     *bool   `json:"run_at_login,omitempty"`
	HostOverride   *string `json:"host_override,omitempty"`
	WbClientPath   *string `json:"wb_client_path,omitempty"`
}

// SaveSettings 保存设置并联动：调度重排 + 开机自启注册。
func (s *Service) SaveSettings(p SaveSettingsPatch) (store.Settings, error) {
	var applied store.Settings
	err := s.Store.WithSettings(func(cfg *store.Settings) {
		if p.AutoCheckin != nil {
			cfg.AutoCheckin = *p.AutoCheckin
		}
		if p.Mode != nil && (*p.Mode == "daily" || *p.Mode == "interval") {
			cfg.Mode = *p.Mode
		}
		if p.DailyAt != nil && validHHMM(*p.DailyAt) {
			cfg.DailyAt = *p.DailyAt
		}
		if p.JitterMinutes != nil {
			cfg.JitterMinutes = clampInt(*p.JitterMinutes, 0, 59)
		}
		if p.IntervalMin != nil {
			cfg.IntervalMin = clampInt(*p.IntervalMin, 15, 720)
		}
		if p.AutoRetry != nil {
			cfg.AutoRetry = clampInt(*p.AutoRetry, 0, 5)
		}
		if p.AutoRefreshBal != nil {
			cfg.AutoRefreshBal = *p.AutoRefreshBal
		}
		if p.AutoTaskClaim != nil {
			cfg.AutoTaskClaim = *p.AutoTaskClaim
		}
		if p.OpenWebBase != nil && strings.TrimSpace(*p.OpenWebBase) != "" {
			cfg.OpenWebBase = strings.TrimRight(strings.TrimSpace(*p.OpenWebBase), "/")
		}
		if p.RunAtLogin != nil {
			cfg.RunAtLogin = *p.RunAtLogin
			if err2 := setRunAtLogin(*p.RunAtLogin); err2 != nil {
				s.Log("warn", "SETTINGS", "开机自启设置失败："+err2.Error())
			}
		}
		if p.HostOverride != nil {
			cfg.HostOverride = strings.TrimSpace(*p.HostOverride)
		}
		if p.WbClientPath != nil {
			cfg.WbClientPath = strings.TrimSpace(*p.WbClientPath)
		}
		applied = *cfg
	})
	if err == nil {
		if s.OnResync != nil {
			s.OnResync()
		}
		s.Emit("settings", applied)
		s.Log("info", "SETTINGS", "设置已保存")
	}
	return applied, err
}

// OnResync 设置变更后的调度重排钩子（main 注入 scheduler.Resync）。

func validHHMM(s string) bool {
	var h, m int
	if _, err := fmt.Sscanf(s, "%02d:%02d", &h, &m); err != nil {
		return false
	}
	return h >= 0 && h <= 23 && m >= 0 && m <= 59
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// ─── 网页登录切换（autoclaw 网页版 autoglm_token URL 参数） ───

// WebLoginURL 生成“以该账号打开网页版”的 URL。
// 网页端 checkToken() 读取 ?autoglm_token= 参数并写入 localStorage（bundle 静态还原）。
func (s *Service) WebLoginURL(id string) (string, error) {
	a, ok := s.Store.FindAccount(id)
	if !ok {
		return "", fmt.Errorf("账号不存在")
	}
	if !a.IsAutoClaw() {
		return "", fmt.Errorf("网页登录仅支持 AutoClaw 账号（%s 账号请用「切换客户端登录」）", store.ProviderLabel(a.ProviderID()))
	}
	tok, err := store.OpenText(s.Store.Box(), a.Token)
	if err != nil || tok == "" {
		return "", fmt.Errorf("无法读取该账号 token")
	}
	base := s.Store.GetSettings().OpenWebBase
	if base == "" {
		base = "https://autoglm.zhipuai.cn/"
	}
	if !strings.HasSuffix(base, "/") {
		base += "/"
	}
	return base + "?autoglm_token=" + url.QueryEscape(tok), nil
}

// ─── WorkBuddy 客户端登录切换（写 workbuddy-desktop.info） ───

// SwitchWbClient 把本机 WorkBuddy 客户端切到该账号的登录态（需要账号带导入时保存的会话模板）。
func (s *Service) SwitchWbClient(id string) (string, error) {
	a, ok := s.Store.FindAccount(id)
	if !ok {
		return "", fmt.Errorf("账号不存在")
	}
	if a.ProviderID() != store.ProviderWorkBuddy && a.ProviderID() != store.ProviderWorkBuddyIntl {
		return "", fmt.Errorf("仅 WorkBuddy 账号支持切换客户端登录")
	}
	if !a.Enabled {
		return "", fmt.Errorf("账号已停用，先启用再切换")
	}
	tok, err := store.OpenText(s.Store.Box(), a.Token)
	if err != nil || tok == "" {
		return "", fmt.Errorf("无法读取该账号 token")
	}
	ref, _ := store.OpenText(s.Store.Box(), a.RefreshToken)
	sess := &workbuddy.SessionAccount{
		Token:        tok,
		RefreshToken: ref,
		UID:          a.UID,
		ExpiresAt:    a.ExpiresAt,
		Provider:     a.ProviderID(),
	}
	var tpl map[string]any
	if a.Meta != nil {
		if m, ok := a.Meta["wbSession"].(map[string]any); ok {
			tpl = map[string]any{"session": m}
		}
	}
	if tpl == nil {
		return "", fmt.Errorf("该账号缺少 WorkBuddy 会话模板：请从本机重新导入后再切换")
	}
	customPath := s.Store.GetSettings().WbClientPath
	file, err := workbuddy.WriteSession(sess, tpl, customPath)
	if err != nil {
		s.Log("warn", "WB", fmt.Sprintf("切换客户端登录失败（%s）：%v", a.Name, err))
		return "", err
	}
	// 切换后标记为活动账号
	_ = s.Store.WithSettings(func(cfg *store.Settings) { cfg.ActiveID = a.ID })
	s.Log("info", "WB", fmt.Sprintf("WorkBuddy 客户端已切换登录到：%s（客户端会自动应用 %s）", a.Name, file))
	s.emitAccounts()
	return file, nil
}

// WbActivities 查询 WorkBuddy 账号的网页活动（额外补偿 / 首月赠礼）。
func (s *Service) WbActivities(id string) ([]workbuddy.Activity, error) {
	a, ok := s.Store.FindAccount(id)
	if !ok {
		return nil, fmt.Errorf("账号不存在")
	}
	wb, err := s.wbAccount(a)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return wb.Activities(ctx), nil
}

// WbClaimActivity 领取 WorkBuddy 网页活动（幂等：先查状态，已领/未开启不真打）。
func (s *Service) WbClaimActivity(id, kind string) (string, int64, error) {
	a, ok := s.Store.FindAccount(id)
	if !ok {
		return "", 0, fmt.Errorf("账号不存在")
	}
	wb, err := s.wbAccount(a)
	if err != nil {
		return "", 0, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res := wb.ClaimActivity(ctx, kind)
	if res.Status == "failed" {
		return res.Message, 0, fmt.Errorf("%s", res.Message)
	}
	if res.Status == "checked-in" {
		s.Log("info", "WB", fmt.Sprintf("[%s] %s", a.Name, res.Message))
		s.refreshProviderBalance(a.ID)
	}
	return res.Message, int64(res.ClaimedAmount), nil
}

var platformGOOS = runtime.GOOS
