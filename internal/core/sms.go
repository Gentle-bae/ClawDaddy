package core

// ─── 国内版短信直登（CreditDaddy "小号"线移植） ───
//
// 关键纪律（CreditDaddy autoclawAuth.js 实测结论）：
//   - 服务端按 JWT 的 device_id 对账设备：绝不能复用本机桌面客户端那条 device_id
//     去登录另一个号（会挤掉桌面端会话）。→ 必须自派生新 64-hex 并落库复用。
//   - 同一台机器 + 同 seed 恒得同一 device_id：发码与登录两步天然一致；
//     同号第二次登录也是同一条（"同一账号频繁换机器"风险被规避）。

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"clawdaddy/internal/api"
	"clawdaddy/internal/autoclaw"
	"clawdaddy/internal/store"
)

// smsDeviceID 短信线的设备身份（机器级稳定）。
func smsDeviceID() string {
	return autoclaw.DeriveDeviceID("autoclaw-cn-sms")
}

// SmsSendCode 下发短信验证码。
func (s *Service) SmsSendCode(phone string) (string, error) {
	dev := smsDeviceID()
	c := api.NewClient("", "", dev, api.HostCNPrimary, api.HostCNAccel)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := c.SmsSendCode(ctx, phone); err != nil {
		return "", err
	}
	s.Log("info", "SMS", "验证码已下发（设备身份已派生，落库后复用）")
	return dev, nil
}

// SmsLoginResult 短信登录结果。
type SmsLoginResult struct {
	Name      string `json:"name"`
	Duplicate bool   `json:"duplicate"`
}

// SmsLogin 验证码换 token 对并入库（source=sms-login，区域强制 cn）。
func (s *Service) SmsLogin(phone, code string) (*SmsLoginResult, error) {
	code = strings.TrimSpace(code)
	if code == "" {
		return nil, errors.New("验证码不能为空")
	}
	dev := smsDeviceID()
	c := api.NewClient("", "", dev, api.HostCNPrimary, api.HostCNAccel)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pair, env, err := c.SmsLogin(ctx, phone, code)
	if err != nil {
		return nil, err
	}
	if env != nil && !env.OK() || pair == nil || pair.AccessToken == "" {
		if env != nil {
			return nil, fmt.Errorf("登录失败（code=%d %s）", env.Code, env.Msg)
		}
		return nil, errors.New("登录失败：服务端未返回凭据")
	}
	// 归属线以 JWT 为准（短信线应必是 cn）
	region := autoclaw.RegionOfToken(pair.RefreshToken)
	if region == "" {
		region = autoclaw.RegionOfToken(pair.AccessToken)
	}
	uid := autoclaw.UserIDOfToken(pair.AccessToken)
	if uid == "" {
		uid = autoclaw.UserIDOfToken(pair.RefreshToken)
	}
	phoneClean, _ := api.CleanCNPhone(phone)
	name := maskPhoneView(phoneClean)
	if name == "" {
		name = "AutoClaw CN（短信登录）"
	}
	// 已有同 UID 账号 → 更新凭据
	if existing, ok := s.Store.FindAccountByUID(uid); ok {
		_ = s.Store.WithAccounts(func(list []store.Account) []store.Account {
			for i := range list {
				if list[i].ID == existing.ID {
					list[i].Token = mustSeal(s, pair.AccessToken)
					if pair.RefreshToken != "" {
						list[i].RefreshToken = mustSeal(s, pair.RefreshToken)
					}
					list[i].DeviceID = dev
					list[i].Region = region
				}
			}
			return list
		})
		s.emitAccounts()
		return &SmsLoginResult{Name: existing.Name, Duplicate: true}, nil
	}
	a := store.Account{
		ID:           api.NewUUID(),
		Name:         name,
		Token:        mustSeal(s, pair.AccessToken),
		RefreshToken: mustSeal(s, pair.RefreshToken),
		UID:          uid,
		Phone:        maskPhoneView(phoneClean),
		Host:         api.HostCNPrimary,
		Accel:        api.HostCNAccel,
		DeviceID:     dev,
		Region:       region,
		Source:       "sms-login",
		Enabled:      true,
		CreatedAt:    store.NowISO(),
	}
	c2 := api.NewClient(pair.AccessToken, pair.RefreshToken, dev, api.HostCNPrimary, api.HostCNAccel)
	s.hydrateAccount(ctx, &a, c2)
	if err := s.Store.PutAccount(a); err != nil {
		return nil, err
	}
	s.Log("info", "SMS", fmt.Sprintf("短信直登成功：%s（uid=%s）", name, uid))
	s.emitAccounts()
	return &SmsLoginResult{Name: name}, nil
}
