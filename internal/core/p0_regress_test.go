package core

// ─── P0 回归测试（实测问题清单 2026-12-08：BUG-A / BUG-B） ───
//
// 规范 §7.2：每个根因先在旧代码上复现（跑出失败证据），修复后同一测试必须全绿。
//   BUG-A：历史会话旧 token 被当成"已更新"写入（expiresAt 相等/为零值时覆盖 + renewed）
//   BUG-B：浏览器登录成功后账号不自动启用、UI 不刷新（不写 Enabled / 不 emitAccounts）

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"clawdaddy/internal/store"
)

// emitCounter 捕获 accounts 事件次数（BUG-B：登录成功后 UI 必须收到账号列表更新）。
type emitCounter struct {
	mu       sync.Mutex
	accounts int
}

func (c *emitCounter) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.accounts
}

// newEmitService 同 newTestService，但带 emit 计数与日志捕获。
func newEmitService(t *testing.T) (*Service, *emitCounter, *[]string) {
	t.Helper()
	t.Setenv("CLAWDADDY_HOME", t.TempDir())
	box, err := store.NewSecretBox()
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(box)
	if err != nil {
		t.Fatal(err)
	}
	ec := &emitCounter{}
	var logs []string
	svc := New(st, func(level, tag, msg string) {
		logs = append(logs, level+"|"+tag+"|"+msg)
	}, func(event string, _ any) {
		if event == "accounts" {
			ec.mu.Lock()
			ec.accounts++
			ec.mu.Unlock()
		}
	})
	t.Cleanup(svc.Close)
	return svc, ec, &logs
}

// ─── BUG-A：过期候选绝不覆盖凭据 ───

func TestP0A_ExpiredCandidateNeverOverwrites(t *testing.T) {
	svc, _, logs := newEmitService(t)
	now := time.Now()

	t.Run("到期时间相等的历史会话不得覆盖（实测 15:58 场景）", func(t *testing.T) {
		same := now.AddDate(0, 0, -30).UTC().Format(time.RFC3339)
		oldTok := wbJWT("uid-bae", now.AddDate(0, 0, -30))
		_ = svc.Store.PutAccount(store.Account{
			ID: "acc-bae", Name: "bae", Provider: store.ProviderWorkBuddy,
			Token: mustSeal(svc, oldTok), UID: "uid-bae",
			ExpiresAt: same, Enabled: true,
			LastResult: &store.Result{Status: "ok", Message: "历史状态", At: store.NowISO()},
		})
		hist := candProvider{
			Provider: store.ProviderWorkBuddy, Token: oldTok, Refresh: "ref-old",
			UID: "uid-bae", Name: "bae", ExpiresAt: same,
			SourcePath:  "C:\\auth\\workbuddy-desktop.2026-09-21.info",
			SessionType: "history",
			Detail:      "WorkBuddy(国内版)：bae（...workbuddy-desktop.2026-09-21.info，历史会话）",
		}
		if _, err := svc.storeWbSession(wbCtx(), hist); err != nil {
			t.Fatal(err)
		}
		a, _ := svc.Store.FindAccountByProviderUID(store.ProviderWorkBuddy, "uid-bae")
		tok, _ := store.OpenText(svc.Store.Box(), a.Token)
		if tok != oldTok {
			t.Errorf("过期历史会话覆盖了账号库凭据（token 已被替换）")
		}
		if a.ExpiresAt != same {
			t.Errorf("ExpiresAt 被改写：%s", a.ExpiresAt)
		}
		if a.LastResult != nil && a.LastResult.Status == "renewed" {
			t.Errorf("过期候选入库不得写 renewed（实测写的正是 renewed/登录态已从本机更新），got %+v", a.LastResult)
		}
	})

	t.Run("账号库无到期时间、候选已过期 → 不得覆盖", func(t *testing.T) {
		oldTok := wbJWT("uid-ace2", now.AddDate(0, 0, -60))
		_ = svc.Store.PutAccount(store.Account{
			ID: "acc-ace2", Name: "Ace2", Provider: store.ProviderWorkBuddy,
			Token: mustSeal(svc, oldTok), UID: "uid-ace2", Enabled: true,
		})
		hist := candProvider{
			Provider: store.ProviderWorkBuddy, Token: oldTok, Refresh: "ref-old",
			UID: "uid-ace2", Name: "Ace2",
			ExpiresAt: now.AddDate(0, 0, -45).UTC().Format(time.RFC3339),
		}
		if _, err := svc.storeWbSession(wbCtx(), hist); err != nil {
			t.Fatal(err)
		}
		a, _ := svc.Store.FindAccountByProviderUID(store.ProviderWorkBuddy, "uid-ace2")
		tok, _ := store.OpenText(svc.Store.Box(), a.Token)
		if tok != oldTok || a.ExpiresAt != "" {
			t.Errorf("过期候选覆盖了无到期时间的账号库凭据（ExpiresAt=%q）", a.ExpiresAt)
		}
	})

	t.Run("新旧凭据都过期但候选更旧 → 不得覆盖", func(t *testing.T) {
		keepTok := wbJWT("uid-keep", now.AddDate(0, 0, -5))
		_ = svc.Store.PutAccount(store.Account{
			ID: "acc-keep", Name: "Keep", Provider: store.ProviderWorkBuddy,
			Token: mustSeal(svc, keepTok), UID: "uid-keep",
			ExpiresAt: now.AddDate(0, 0, -5).UTC().Format(time.RFC3339), Enabled: true,
		})
		hist := candProvider{
			Provider: store.ProviderWorkBuddy, Token: wbJWT("uid-keep", now.AddDate(0, 0, -90)), Refresh: "ref-old",
			UID: "uid-keep", Name: "Keep",
			ExpiresAt: now.AddDate(0, 0, -90).UTC().Format(time.RFC3339),
		}
		if _, err := svc.storeWbSession(wbCtx(), hist); err != nil {
			t.Fatal(err)
		}
		a, _ := svc.Store.FindAccountByProviderUID(store.ProviderWorkBuddy, "uid-keep")
		tok, _ := store.OpenText(svc.Store.Box(), a.Token)
		if tok != keepTok {
			t.Errorf("更旧的历史快照覆盖了账号库凭据")
		}
	})

	_ = logs // 修复后断言日志（见 TestP0A_LogMentionsKeep）
}

func TestP0A_LogMentionsKeep(t *testing.T) {
	svc, _, logs := newEmitService(t)
	now := time.Now()
	same := now.AddDate(0, 0, -30).UTC().Format(time.RFC3339)
	oldTok := wbJWT("uid-log", now.AddDate(0, 0, -30))
	_ = svc.Store.PutAccount(store.Account{
		ID: "acc-log", Name: "LogCase", Provider: store.ProviderWorkBuddy,
		Token: mustSeal(svc, oldTok), UID: "uid-log", ExpiresAt: same, Enabled: true,
	})
	hist := candProvider{
		Provider: store.ProviderWorkBuddy, Token: oldTok, Refresh: "ref-old",
		UID: "uid-log", Name: "LogCase", ExpiresAt: same, SessionType: "history",
	}
	if _, err := svc.storeWbSession(wbCtx(), hist); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(*logs, "\n")
	if !strings.Contains(joined, "未覆盖") {
		t.Errorf("保留凭据时日志必须明确说明未覆盖，日志：\n%s", joined)
	}
	if strings.Contains(joined, "凭据已更新：LogCase") {
		t.Errorf("保留凭据时不得再报「凭据已更新」（误导），日志：\n%s", joined)
	}
}

// ─── BUG-A 新账号路径：过期候选（含 refresh）不再自动 refresh（防止顶掉活链），直接 needs_relogin 停用 ───

func TestP0A_ExpiredNewAccountGoesNeedsReloginNoRefresh(t *testing.T) {
	svc, _, logs := newEmitService(t)
	now := time.Now()
	hist := candProvider{
		Provider: store.ProviderWorkBuddy,
		Token:    wbJWT("uid-fresh", now.AddDate(0, 0, -1)),
		Refresh:  "ref-maybe-live",
		UID:      "uid-fresh", Name: "Fresh",
		ExpiresAt: now.AddDate(0, 0, -1).UTC().Format(time.RFC3339),
	}
	name, err := svc.storeWbSession(wbCtx(), hist)
	if err != nil {
		t.Fatal(err)
	}
	a, ok := svc.Store.FindAccountByProviderUID(store.ProviderWorkBuddy, "uid-fresh")
	if !ok {
		t.Fatal("过期候选应按 needs_relogin 入库（保留可见性）")
	}
	if a.Enabled {
		t.Error("过期候选入库必须 Enabled=false（不参与自动签到）")
	}
	if a.LastResult == nil || (a.LastResult.Status != "needs_relogin" && a.LastResult.Status != "expired") {
		t.Errorf("LastResult.Status = %+v, want needs_relogin/expired", a.LastResult)
	}
	if !strings.Contains(name, "需重新登录") {
		t.Errorf("名称应带「需重新登录」后缀，got %s", name)
	}
	if got := strings.Join(*logs, "\n"); strings.Contains(got, "尝试一次刷新") {
		t.Errorf("过期历史会话严禁拿旧 refresh_token 去刷新（单次轮换会顶掉活链），日志：\n%s", got)
	}
}

// ─── BUG-B：登录成功必须复启用 + emitAccounts ───

func TestP0B_WbLoginSuccessReenablesAndEmits(t *testing.T) {
	svc, ec, _ := newEmitService(t)
	now := time.Now()
	// 15:58:53 状态：凭据链被服务端作废 → markNeedsRelogin（停用 + needs_relogin）
	_ = svc.Store.PutAccount(store.Account{
		ID: "acc-ace", Name: "Ace", Provider: store.ProviderWorkBuddy,
		Token:        mustSeal(svc, wbJWT("uid-ace", now.AddDate(0, 0, -1))),
		RefreshToken: mustSeal(svc, "ref-old"), UID: "uid-ace",
		ExpiresAt:  now.AddDate(0, 0, -1).UTC().Format(time.RFC3339),
		Enabled:    false,
		LastResult: &store.Result{Status: "needs_relogin", Message: "凭据链已被服务端作废", At: store.NowISO()},
	})
	before := ec.count()
	// 15:59:57 浏览器登录成功（同 UID，新凭据有效）
	login := candProvider{
		Provider: store.ProviderWorkBuddy,
		Token:    wbJWT("uid-ace", now.Add(24*time.Hour)),
		Refresh:  "ref-new", UID: "uid-ace", Name: "Ace",
		ExpiresAt: now.Add(24 * time.Hour).UTC().Format(time.RFC3339),
		Host:      "www.codebuddy.cn", SessionType: "browser",
		SourcePath: "browser-login",
		Detail:     "WorkBuddy 浏览器登录（plugin auth：www.codebuddy.cn）",
	}
	name, err := svc.storeWbSession(wbCtx(), login)
	if err != nil {
		t.Fatal(err)
	}
	if name != "Ace" {
		t.Errorf("name = %s", name)
	}
	a, _ := svc.Store.FindAccountByProviderUID(store.ProviderWorkBuddy, "uid-ace")
	if !a.Enabled {
		t.Error("BUG-B：登录成功后账号必须自动复启用（实测需要手动启用）")
	}
	if a.LastResult == nil || a.LastResult.Status != "renewed" {
		t.Errorf("登录成功后 LastResult.Status = %+v, want renewed", a.LastResult)
	}
	if a.ExpiresAt != login.ExpiresAt {
		t.Errorf("新到期时间未落库：%s", a.ExpiresAt)
	}
	if ec.count() <= before {
		t.Error("BUG-B：登录成功后必须 emitAccounts 刷新 UI（实测界面要关掉重开才显示）")
	}
}

func TestP0B_NewWbAccountEmits(t *testing.T) {
	svc, ec, _ := newEmitService(t)
	now := time.Now()
	before := ec.count()
	login := candProvider{
		Provider: store.ProviderWorkBuddy,
		Token:    wbJWT("uid-new", now.Add(24*time.Hour)),
		Refresh:  "ref-new", UID: "uid-new", Name: "NewUser",
		ExpiresAt:   now.Add(24 * time.Hour).UTC().Format(time.RFC3339),
		SessionType: "browser",
	}
	if _, err := svc.storeWbSession(wbCtx(), login); err != nil {
		t.Fatal(err)
	}
	if ec.count() <= before {
		t.Error("新账号入库后必须 emitAccounts")
	}
}

// ─── BUG-B（AutoClaw 线同理）：VerifyAndStore 原位更新必须复启用 + emit ───

func TestP0B_AutoClawVerifyAndStoreReenables(t *testing.T) {
	svc, ec, _ := newEmitService(t)
	m := newCoreMock(t)
	_ = svc.Store.WithSettings(func(c *store.Settings) { c.HostOverride = m.ts.URL })
	dead := store.Account{
		ID: "acc-ac", Name: "旧号", Provider: store.ProviderAutoClaw,
		Token: mustSeal(svc, "eyJtoken.for.mock"), UID: "100",
		Enabled:    false,
		LastResult: &store.Result{Status: "needs_relogin", Message: "作废", At: store.NowISO()},
	}
	_ = svc.Store.PutAccount(dead)
	before := ec.count()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	name, err := svc.VerifyAndStore(ctx, "eyJtoken.for.mock", "", "", "browser")
	if err != nil {
		t.Fatal(err)
	}
	a, _ := svc.Store.FindAccount("acc-ac")
	if !a.Enabled {
		t.Error("BUG-B（AutoClaw）：验证入库成功后必须复启用")
	}
	if a.LastResult == nil || a.LastResult.Status != "renewed" {
		t.Errorf("LastResult = %+v, want renewed", a.LastResult)
	}
	if ec.count() <= before {
		t.Error("BUG-B（AutoClaw）：原位更新后必须 emitAccounts")
	}
	_ = name
}

var _ = errors.New // 保持 import 稳定
