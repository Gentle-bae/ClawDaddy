package core

// ─── P1 / §13 回归测试（实测问题清单 2026-12-08：BUG-C/I/J/K/L + 施工单 §13） ───

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"clawdaddy/internal/store"
)

// ─── BUG-C/I：状态派生 —— expiresAt 过期 / 失效类一律进对应状态，不管 enabled ───

func TestP1C_EffectiveStateDerivation(t *testing.T) {
	past := time.Now().AddDate(0, 0, -30).UTC().Format(time.RFC3339)
	future := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	cases := []struct {
		name string
		acc  store.Account
		want string
	}{
		{
			// 实测 bae：enabled=true + last_result=renewed + 凭据 10-21 已过期
			name: "bae 场景：启用+renewed+已过期 → expired",
			acc: store.Account{
				ID: "a", Enabled: true, ExpiresAt: past,
				LastResult: &store.Result{Status: "renewed"},
			},
			want: "expired",
		},
		{
			name: "停用+needs_relogin → needs_relogin（不是笼统 disabled）",
			acc: store.Account{
				ID: "b", Enabled: false,
				LastResult: &store.Result{Status: "needs_relogin"},
			},
			want: "needs_relogin",
		},
		{
			// 实测 ZCode 8e65cc：停用 + needs_relogin，旧口径显示"已停用"
			name: "停用+verify_failed 旧数据 → needs_relogin",
			acc: store.Account{
				ID: "c", Enabled: false,
				LastResult: &store.Result{Status: "verify_failed"},
			},
			want: "needs_relogin",
		},
		{
			// 实测 AutoClaw 用户3203：停用 + network_error 要显示"网络异常"
			name: "停用+network_error → network_error",
			acc: store.Account{
				ID: "d", Enabled: false,
				LastResult: &store.Result{Status: "network_error"},
			},
			want: "network_error",
		},
		{
			name: "纯停用（无失效状态）→ disabled",
			acc:  store.Account{ID: "e", Enabled: false},
			want: "disabled",
		},
		{
			name: "正常启用 → valid",
			acc:  store.Account{ID: "f", Enabled: true, ExpiresAt: future},
			want: "valid",
		},
		{
			name: "最近结果 ok 但凭据已过期 → expired",
			acc: store.Account{
				ID: "g", Enabled: true, ExpiresAt: past,
				LastResult: &store.Result{Status: "ok"},
			},
			want: "expired",
		},
	}
	for _, c := range cases {
		if got := AccountEffectiveState(c.acc); got != c.want {
			t.Errorf("%s：AccountEffectiveState = %s, want %s", c.name, got, c.want)
		}
	}
}

// ─── BUG-I：启动清扫停用过期启用账号 ───

func TestP1I_StartupSweepDisablesExpired(t *testing.T) {
	svc, ec, logs := newEmitService(t)
	now := time.Now()
	past := now.AddDate(0, 0, -10).UTC().Format(time.RFC3339)
	_ = svc.Store.PutAccount(store.Account{
		ID: "acc-exp", Name: "bae", Provider: store.ProviderWorkBuddy,
		Token: mustSeal(svc, "x"), UID: "u1", Enabled: true, ExpiresAt: past,
		LastResult: &store.Result{Status: "renewed", Message: "旧的误导状态", At: store.NowISO()},
	})
	_ = svc.Store.PutAccount(store.Account{
		ID: "acc-ok", Name: "ok", Provider: store.ProviderWorkBuddy,
		Token: mustSeal(svc, "y"), UID: "u2", Enabled: true,
		ExpiresAt: now.Add(48 * time.Hour).UTC().Format(time.RFC3339),
	})
	_ = svc.Store.PutAccount(store.Account{
		ID: "acc-unknown", Name: "unknown-exp", Provider: store.ProviderMiniMax,
		Token: mustSeal(svc, "z"), UID: "u3", Enabled: true, // ExpiresAt 零值
	})
	before := ec.count()
	svc.StartupSweep()

	a, _ := svc.Store.FindAccount("acc-exp")
	if a.Enabled {
		t.Error("BUG-I：凭据明确过期的启用账号必须被清扫停用")
	}
	if a.LastResult == nil || a.LastResult.Status != "expired" {
		t.Errorf("清扫后状态 = %+v, want expired", a.LastResult)
	}
	if st := AccountEffectiveState(a); st != "expired" {
		t.Errorf("有效状态 = %s", st)
	}
	ok, _ := svc.Store.FindAccount("acc-ok")
	if !ok.Enabled {
		t.Error("有效账号不得被清扫误伤")
	}
	unk, _ := svc.Store.FindAccount("acc-unknown")
	if !unk.Enabled {
		t.Error("到期时间未知的账号不得被清扫（零值 ExpiresAt）")
	}
	if ec.count() <= before {
		t.Error("清扫有变更时必须 emitAccounts")
	}
	joined := strings.Join(*logs, "\n")
	if !strings.Contains(joined, "启动清扫") || !strings.Contains(joined, "1 个") {
		t.Errorf("清扫日志缺失或不准确：\n%s", joined)
	}
	// 幂等：再跑一次无变更
	svc.StartupSweep()
}

// ─── BUG-J：同账号重复日志熔断 ───

func TestP1J_LogDedupSuppressesStorm(t *testing.T) {
	svc, _, logs := newEmitService(t)
	msg := "[Ace] WorkBuddy 凭据链已被服务端作废，标记需重新登录（不再参与自动签到）"
	svc.LogDedup("warn", "WB", "WB-DEAD|Ace", msg)
	svc.LogDedup("warn", "WB", "WB-DEAD|Ace", msg)
	svc.LogDedup("warn", "WB", "WB-DEAD|Ace", msg)
	svc.LogDedup("warn", "WB", "WB-DEAD|Ace", msg) // 实测 15:58:51-53 同一条 4 次
	svc.LogDedup("warn", "WB", "WB-DEAD|bae", "[bae] WorkBuddy 凭据链已被服务端作废")

	got := 0
	for _, l := range *logs {
		if strings.Contains(l, "WB|"+msg) || strings.Contains(l, msg) {
			got++
		}
	}
	if got != 1 {
		t.Errorf("同 key 日志 4 次只应记 1 次（实测风暴 4 条），got %d：\n%v", got, *logs)
	}
	if len(*logs) != 2 {
		t.Errorf("不同账号各自记一次，应为 2 条日志，got %d", len(*logs))
	}
}

// ─── BUG-K：network_error 停用账号在额度/验证成功后自动复启用 ───

func TestP1K_NetworkErrorVerifiedReenables(t *testing.T) {
	svc, _, _ := newEmitService(t)
	c := candProvider{Provider: store.ProviderMiniMax, Token: "m", UID: "mm-k", Name: "MM"}
	svc.storeUnverified(c, errConst("Get https://agent.minimax.cn: EOF"))
	a, _ := svc.Store.FindAccountByProviderUID(store.ProviderMiniMax, "mm-k")
	if a.Enabled {
		t.Fatal("前置：未验证候选必须停用")
	}
	// 手动「刷新额度」成功（saveQuota 成功路径）→ 自动复启用
	ws := &store.WalletSet{Remaining: 100, Unit: "额度"}
	if err := saveQuota(svc, a.ID, ws); err != nil {
		t.Fatal(err)
	}
	a2, _ := svc.Store.FindAccountByProviderUID(store.ProviderMiniMax, "mm-k")
	if !a2.Enabled {
		t.Error("BUG-K：额度验证成功后必须自动复启用（否则用户要手动启用）")
	}
	if a2.LastResult == nil || a2.LastResult.Status != "renewed" {
		t.Errorf("复启用后状态 = %+v, want renewed", a2.LastResult)
	}
	if a2.Balance == nil || a2.Balance.Remaining != 100 {
		t.Errorf("额度未落库：%+v", a2.Balance)
	}
	// 用户手动停用的账号（非失败状态）不受 markVerifiedIfPending 影响
	_ = svc.Store.PutAccount(store.Account{
		ID: "acc-manual", Name: "手动停用", Provider: store.ProviderTrae,
		Token: mustSeal(svc, "t"), UID: "tr-man", Enabled: false,
		LastResult: &store.Result{Status: "ok", Message: "正常", At: store.NowISO()},
	})
	_ = saveQuota(svc, "acc-manual", ws)
	m, _ := svc.Store.FindAccount("acc-manual")
	if m.Enabled {
		t.Error("用户手动停用的账号不得被 markVerifiedIfPending 擅自启用")
	}
}

// ─── BUG-L：UI 视图携带 ui_state（分组/统计同口径） ───

func TestP1L_AccountViewCarriesUIState(t *testing.T) {
	svc, _, _ := newEmitService(t)
	past := time.Now().AddDate(0, 0, -5).UTC().Format(time.RFC3339)
	_ = svc.Store.PutAccount(store.Account{
		ID: "acc-b", Name: "bae", Provider: store.ProviderWorkBuddy,
		Token: mustSeal(svc, "x"), UID: "u", Enabled: true, ExpiresAt: past,
		LastResult: &store.Result{Status: "renewed"},
	})
	views := svc.ListAccounts()
	if len(views) != 1 {
		t.Fatal("视图数量不符")
	}
	if views[0].UIState != "expired" {
		t.Errorf("ui_state = %s, want expired（BUG-C：需重新登录分组依据）", views[0].UIState)
	}
}

// ─── §13：ZCode 数据迁移（备份后移除，绝不静默丢数据） ───

func TestP13_ZCodeMigration(t *testing.T) {
	svc, _, logs := newEmitService(t)
	dataDir := store.DataDir()
	// 账号库：1 个 zcode 旧账号 + 1 个正常账号
	_ = svc.Store.PutAccount(store.Account{
		ID: "acc-zc", Name: "ZCode 8e65cc", Provider: "zcode",
		Token: mustSeal(svc, "sealed-zc"), UID: "u-zc", Enabled: false,
		LastResult: &store.Result{Status: "needs_relogin", Message: "旧账号", At: store.NowISO()},
	})
	_ = svc.Store.PutAccount(store.Account{
		ID: "acc-keep", Name: "AutoClaw 26d26d", Provider: store.ProviderAutoClaw,
		Token: mustSeal(svc, "sealed-ac"), UID: "u-ac", Enabled: true,
	})
	// 旧版遗留数据文件
	if err := os.WriteFile(filepath.Join(dataDir, "zcode.json"), []byte(`{"legacy":true}`), 0o600); err != nil {
		t.Fatal(err)
	}

	svc.MigrateRemovedProviders()

	// zcode 账号已从账号库移除
	if _, ok := svc.Store.FindAccount("acc-zc"); ok {
		t.Error("zcode 账号应已从账号库移除")
	}
	keep, ok := svc.Store.FindAccount("acc-keep")
	if !ok || !keep.Enabled {
		t.Error("非 zcode 账号必须原样保留")
	}
	// 备份文件存在且包含原账号（凭据保持加密形态）
	matches, _ := filepath.Glob(filepath.Join(dataDir, "zcode-accounts-backup-*.json"))
	if len(matches) != 1 {
		t.Fatalf("应生成 1 个迁移备份文件，got %d", len(matches))
	}
	raw, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	var backup struct {
		Accounts []store.Account `json:"accounts"`
		Reason   string          `json:"reason"`
	}
	if err := json.Unmarshal(raw, &backup); err != nil {
		t.Fatalf("备份文件解析失败：%v", err)
	}
	if len(backup.Accounts) != 1 || backup.Accounts[0].ID != "acc-zc" {
		t.Errorf("备份内容不符：%+v", backup.Accounts)
	}
	sealed := backup.Accounts[0].Token
	if sealed == "sealed-zc" || !(strings.HasPrefix(sealed, "dpapi:") || strings.HasPrefix(sealed, "local:")) {
		t.Errorf("备份里的凭据必须保持加密形态（不得明文落盘），got %.20s…", sealed)
	}
	// zcode.json 已改名保留
	if _, err := os.Stat(filepath.Join(dataDir, "zcode.json")); !os.IsNotExist(err) {
		t.Error("zcode.json 应已改名")
	}
	renamed, _ := filepath.Glob(filepath.Join(dataDir, "zcode.json.removed-backup-*"))
	if len(renamed) != 1 {
		t.Errorf("zcode.json 应改名保留，got %v", renamed)
	}
	joined := strings.Join(*logs, "\n")
	if !strings.Contains(joined, "已备份后移除") || !strings.Contains(joined, "1 条") {
		t.Errorf("迁移日志必须写明处理条数：\n%s", joined)
	}
	// 幂等：再跑一次不产生第二个备份
	svc.MigrateRemovedProviders()
	matches2, _ := filepath.Glob(filepath.Join(dataDir, "zcode-accounts-backup-*.json"))
	if len(matches2) != 1 {
		t.Errorf("迁移必须幂等，备份文件数 = %d", len(matches2))
	}
}
