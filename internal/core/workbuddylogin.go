package core

// ─── WorkBuddy 官方浏览器登录（插件授权链路） ───
//
// 与 WorkBuddy 桌面端同流程：POST /v2/plugin/auth/state → authUrl（系统浏览器打开）
// → 轮询 auth/token → login/account → 组装会话 → 与本机导入同口径入库。
// 登录成功 = 服务端返回 accessToken + 账号信息（不是"打开官网首页"）。
//
// 事件复用 "browserlogin"（mode: plugin），UI 无需新增事件通道。

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"sync"
	"time"

	"clawdaddy/internal/workbuddy"
)

// wbLoginMu 串行化 WorkBuddy 浏览器登录会话。
var (
	wbLoginMu     sync.Mutex
	wbCancelFlag  = false
	wbActiveFlag  = false
	openBrowserFn = defaultOpenBrowser // 测试注入点
)

// defaultOpenBrowser 系统默认浏览器打开 URL（不阻塞；Windows 走 rundll32 不闪黑框）。
func defaultOpenBrowser(url string) error {
	switch runtime.GOOS {
	case "windows":
		if err := exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start(); err == nil {
			return nil
		}
		return exec.Command("cmd", "/c", "start", "", url).Start()
	case "darwin":
		return exec.Command("open", url).Start()
	default:
		return exec.Command("xdg-open", url).Start()
	}
}

// StartWbBrowserLogin 启动 WorkBuddy 官方插件登录（异步）。
// provider: workbuddy（国内）/ workbuddy-intl。
func (s *Service) StartWbBrowserLogin(provider string) error {
	wbLoginMu.Lock()
	if wbActiveFlag {
		wbLoginMu.Unlock()
		return errors.New("已有 WorkBuddy 登录会话在进行中，请先完成或取消")
	}
	wbLoginMu.Unlock()
	if provider != "workbuddy" && provider != "workbuddy-intl" {
		provider = "workbuddy"
	}
	// 1. 初始化（同步，要拿 authUrl）
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ls, err := workbuddy.StartLogin(ctx, provider)
	if err != nil {
		return err
	}
	// 2. 打开授权页（authUrl；不是官网首页）
	if err := openBrowserFn(ls.AuthURL); err != nil {
		return fmt.Errorf("打开授权页失败：%v", err)
	}
	s.emitLoginEvent("started", "已打开 WorkBuddy 授权页（"+ls.Host+"），请在浏览器完成登录，登录成功后自动入库", "")
	// 3. 后台轮询
	wbLoginMu.Lock()
	wbActiveFlag = true
	wbCancelFlag = false
	wbLoginMu.Unlock()
	go func() {
		defer func() {
			wbLoginMu.Lock()
			wbActiveFlag = false
			wbCancelFlag = false
			wbLoginMu.Unlock()
		}()
		deadline := time.Now().Add(10 * time.Minute) // 服务端 state 有效期 10 分钟
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
			}
			if s.wbLoginCanceled() {
				s.emitLoginEvent("canceled", "已取消 WorkBuddy 登录", "")
				return
			}
			if time.Now().After(deadline) {
				s.emitLoginEvent("timeout", "等待超时（10 分钟）：请重新发起登录并在浏览器完成授权", "")
				return
			}
			pctx, pcancel := context.WithTimeout(context.Background(), 15*time.Second)
			session, done, perr := ls.Poll(pctx)
			pcancel()
			if perr != nil {
				s.emitLoginEvent("error", perr.Error(), "")
				return
			}
			if !done {
				continue // 等待用户授权（11217/12151）
			}
			// 4. 入库（与本机导入同口径：合并保护 + 过期处理）
			rec := workbuddy.SessionToAccount(session)
			if rec == nil {
				s.emitLoginEvent("error", "WorkBuddy 返回的 token 无法识别（签发方不是 CodeBuddy / WorkBuddy）", "")
				return
			}
			name, err := s.storeWbSession(context.Background(), candProvider{
				Provider:    rec.Provider,
				Token:       rec.Token,
				Refresh:     rec.RefreshToken,
				UID:         rec.UID,
				Name:        rec.Name,
				ExpiresAt:   rec.ExpiresAt,
				Host:        rec.Domain,
				SourcePath:  "browser-login",
				SessionType: "browser",
				Meta: map[string]any{
					"domain":       rec.Domain,
					"enterpriseId": rec.EnterpriseID,
					"phone":        rec.Phone,
					"wbSession":    rec.Session,
					"sessionType":  "browser",
					"sourcePath":   "browser-login",
				},
				Detail: "WorkBuddy 浏览器登录（plugin auth：" + ls.Host + "）",
			})
			if err != nil {
				s.emitLoginEvent("error", "登录态入库失败："+err.Error(), "")
				return
			}
			s.emitLoginEvent("captured", "WorkBuddy 登录成功，已验证入库", name)
			s.Submit(func() { _ = s.RefreshAccountLatest(name) })
			return
		}
	}()
	return nil
}

// CancelWbBrowserLogin 取消进行中的 WorkBuddy 登录轮询。
func (s *Service) CancelWbBrowserLogin() {
	wbLoginMu.Lock()
	wbCancelFlag = true
	wbLoginMu.Unlock()
	s.Log("info", "BLOGIN", "已请求取消 WorkBuddy 登录")
}

func (s *Service) wbLoginCanceled() bool {
	wbLoginMu.Lock()
	defer wbLoginMu.Unlock()
	return wbCancelFlag
}
