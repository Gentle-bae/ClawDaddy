package core

// ─── 邀请码（裂变活动）模块（CreditDaddy fission-v2 移植） ───
//
// ⚠ 上游配置 bind_inviter_reward_event="bind_and_query"：读 status 可能结算发奖，
// 只在用户打开邀请弹窗时读取，绝不挂进轮询；bind 有副作用且每号仅一次。

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"clawdaddy/internal/store"
)

// InviteStatus 查询账号的邀请活动状态。
func (s *Service) InviteStatus(id string) (*InviteView, error) {
	a, ok := s.Store.FindAccount(id)
	if !ok {
		return nil, errors.New("账号不存在")
	}
	if !a.IsAutoClaw() {
		return nil, fmt.Errorf("邀请码活动为 AutoClaw 线独占功能（%s 账号不适用）", store.ProviderLabel(a.ProviderID()))
	}
	c, _, err := s.clientFor(a)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	info, env, err := c.InviteStatus(ctx)
	if err != nil {
		return nil, err
	}
	if env != nil && env.Unauth() {
		if s.tryRefresh(ctx, &a, c) {
			info, env, err = c.InviteStatus(ctx)
		}
	}
	if err != nil {
		return nil, err
	}
	if env != nil && !env.OK() {
		return nil, fmt.Errorf("邀请状态读取失败（code=%d %s）", env.Code, env.Msg)
	}
	return &InviteView{
		Account:        a.Name,
		MyCode:         info.MyCode,
		CanShare:       info.CanShare,
		BindStatus:     info.BindStatus,
		CanBind:        info.CanBind,
		InviterReward:  info.InviterReward,
		RewardLimit:    info.RewardLimit,
		RewardedCount:  info.RewardedCnt,
		InvitedCount:   info.InvitedCnt,
		InviteeReward:  info.InviteeReward,
		ActivityOn:     info.ActivityOn,
		ActivityStatus: info.ActivitySt,
	}, nil
}

// InviteView UI 展示视图。
type InviteView struct {
	Account        string `json:"account"`
	MyCode         string `json:"my_code"`
	CanShare       bool   `json:"can_share"`
	BindStatus     string `json:"bind_status"`
	CanBind        bool   `json:"can_bind"`
	InviterReward  int64  `json:"inviter_reward"`
	RewardLimit    int64  `json:"reward_limit"`
	RewardedCount  int64  `json:"rewarded_count"`
	InvitedCount   int64  `json:"invited_count"`
	InviteeReward  int64  `json:"invitee_reward"`
	ActivityOn     bool   `json:"activity_on"`
	ActivityStatus string `json:"activity_status"`
}

// InviteBind 绑定邀请码（⚠ 每号仅一次，成功后不可撤销）。
func (s *Service) InviteBind(id, code string) (string, error) {
	a, ok := s.Store.FindAccount(id)
	if !ok {
		return "", errors.New("账号不存在")
	}
	if !a.IsAutoClaw() {
		return "", fmt.Errorf("邀请码绑定为 AutoClaw 线独占功能（%s 账号不适用）", store.ProviderLabel(a.ProviderID()))
	}
	code = strings.TrimSpace(code)
	if code == "" {
		return "", errors.New("邀请码不能为空")
	}
	c, _, err := s.clientFor(a)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	env, err := c.InviteBind(ctx, code)
	if err != nil {
		return "", err
	}
	if env != nil && env.Unauth() {
		if s.tryRefresh(ctx, &a, c) {
			env, err = c.InviteBind(ctx, code)
		}
	}
	if err != nil {
		return "", err
	}
	if env != nil && !env.OK() {
		// 两个实测过的无效绑定场景 → 人话
		if strings.Contains(env.Msg, "cannot bind your own invite code") {
			return "", errors.New("不能绑定自己账号的邀请码：请填写别人分享给你的邀请码")
		}
		return "", fmt.Errorf("绑定失败（code=%d %s）：请核对邀请码无误，且不是本账号自己的码", env.Code, env.Msg)
	}
	s.Log("info", "INVITE", fmt.Sprintf("[%s] 邀请码已绑定：%s", a.Name, code))
	_ = s.RefreshAccount(a.ID)
	return "绑定成功（奖励按活动规则结算）", nil
}
