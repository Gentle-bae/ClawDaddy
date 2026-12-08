package core

// qoderlogin.go — Qoder 设备码登录（点开浏览器 → 授权 → 自动轮询 → 入库）。
//
// 流程（CreditDaddy authDevice.js 移植）：
//  1. StartDeviceLogin：PKCE verifier/challenge + nonce → authorize_url
//  2. 打开系统浏览器让用户登录授权（URL 5 分钟有效）
//  3. 每 2 秒轮询 deviceToken/poll（202/404 = pending；200 = 拿到 dt- token）
//  4. userinfo 验证 → 按 provider+uid 查重入库 → emit accounts
//
// 事件：emit("qoderlogin", {stage, message, name})，stage ∈ started/pending/captured/timeout/error。

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"clawdaddy/internal/api"
	"clawdaddy/internal/qoder"
	"clawdaddy/internal/store"
)

// qoderLoginState 设备码登录运行状态。
type qoderLoginState struct {
	mu      sync.Mutex
	running bool
	cancel  context.CancelFunc
}

var qlState = &qoderLoginState{}

// StartQoderDeviceLogin 启动设备码登录（region: intl/cn）。
func (s *Service) StartQoderDeviceLogin(region string) error {
	qlState.mu.Lock()
	if qlState.running {
		qlState.mu.Unlock()
		return errors.New("已有设备码登录在进行中，请先取消或等待完成")
	}
	ctx, cancel := context.WithCancel(context.Background())
	qlState.running = true
	qlState.cancel = cancel
	qlState.mu.Unlock()

	if region != qoder.RegionCN {
		region = qoder.RegionIntl
	}
	emit := func(stage, message, name string) {
		s.Emit("qoderlogin", map[string]any{"stage": stage, "message": message, "name": name})
	}
	go func() {
		defer func() {
			cancel()
			qlState.mu.Lock()
			qlState.running = false
			qlState.mu.Unlock()
		}()
		start, err := qoder.StartDeviceLogin(region)
		if err != nil {
			emit("error", "设备码会话生成失败："+err.Error(), "")
			return
		}
		emit("started", "请在浏览器完成 Qoder 登录授权（5 分钟有效）", "")
		// 打开浏览器（main 注入 OnResync 的同款思路：直接用包内 opener）
		if openErr := s.openBrowserForLogin(start.AuthorizeURL); openErr != nil {
			emit("error", "浏览器打开失败，请手动复制链接："+start.AuthorizeURL, "")
		}
		deadline := time.Now().Add(5 * time.Minute)
		for time.Now().Before(deadline) {
			select {
			case <-ctx.Done():
				emit("canceled", "已取消监控", "")
				return
			case <-time.After(2 * time.Second):
			}
			dt, err := qoder.PollDeviceLogin(ctx, region, start.Nonce, start.Verifier)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				emit("error", "轮询失败："+err.Error(), "")
				return
			}
			if dt == nil {
				emit("pending", "等待浏览器授权中（每 2 秒自动检查）", "")
				continue
			}
			// 拿到 token：验证 + 入库
			name, err := s.storeQoderDeviceToken(region, dt)
			if err != nil {
				emit("error", "入库失败："+err.Error(), "")
				return
			}
			emit("captured", "登录态已入库", name)
			s.emitAccounts()
			return
		}
		emit("timeout", "等待授权超时（5 分钟），请重试", "")
	}()
	return nil
}

// storeQoderDeviceToken 设备码 token 验证入库。
func (s *Service) storeQoderDeviceToken(region string, dt *qoder.DeviceToken) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	p, err := VerifyQoderToken(ctx, region, dt.Token)
	if err != nil {
		return "", fmt.Errorf("token 验证失败：%v", err)
	}
	provider := store.ProviderQoder
	if region == qoder.RegionCN {
		provider = store.ProviderQoderCN
	}
	uid := firstNonEmptyStr(dt.UID, p.ID)
	mid := newQoderMachineID()
	name := firstNonEmptyStr(p.DisplayName(), "Qoder "+shortUID(uid))
	if existing, ok := s.Store.FindAccountByProviderUID(provider, uid); ok {
		_ = s.Store.WithAccounts(func(list []store.Account) []store.Account {
			for i := range list {
				if list[i].ID == existing.ID {
					list[i].Token = mustSeal(s, dt.Token)
					list[i].ExpiresAt = dt.ExpiresAt
					list[i].Region = region
					list[i].Meta = mergeMeta(list[i].Meta, map[string]any{"region": region, "machineId": mid})
					list[i].LastResult = &store.Result{Status: "renewed", Message: "设备码登录已更新", At: store.NowISO()}
					name = existing.Name
				}
			}
			return list
		})
		s.Log("info", "QLOGIN", "设备码登录凭据已更新："+name)
		return name, nil
	}
	a := store.Account{
		ID:        api.NewUUID(),
		Name:      name,
		Provider:  provider,
		Token:     mustSeal(s, dt.Token),
		UID:       uid,
		Email:     p.Email,
		Region:    region,
		Source:    "browser",
		Enabled:   true,
		CreatedAt: store.NowISO(),
		ExpiresAt: dt.ExpiresAt,
		Meta:      map[string]any{"region": region, "machineId": mid},
	}
	if err := s.Store.PutAccount(a); err != nil {
		return "", err
	}
	s.Submit(func() { _ = s.refreshProvider(a) })
	s.Log("info", "QLOGIN", fmt.Sprintf("设备码登录成功：%s（%s）", name, region))
	return name, nil
}

// CancelQoderDeviceLogin 取消设备码登录。
func (s *Service) CancelQoderDeviceLogin() {
	qlState.mu.Lock()
	cancel := qlState.cancel
	qlState.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// openBrowserForLogin 打开浏览器（复用 platform_windows/other 的 openBrowser）。
func (s *Service) openBrowserForLogin(url string) error {
	return openBrowser(url)
}

var _ = strings.TrimSpace
