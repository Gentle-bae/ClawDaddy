package core

// ─── 补充测试：ImportCandidates 勾选过滤 / 登录规格（审计缺口 ①⑧） ───

import (
	"testing"
	"time"

	"clawdaddy/internal/store"
)

func TestImportCandidatesRespectsSelection(t *testing.T) {
	svc, _, _ := newTestService(t)
	// 缓存一份扫描结果（3 候选：2 个 will-verify-fail，1 个 do-not-touch）
	cands := []candProvider{
		{Provider: store.ProviderWorkBuddy, Token: wbJWT("u-sel", time.Now().Add(-time.Hour)), UID: "u-sel", Name: "Sel"},
		{Provider: store.ProviderMiniMax, Token: "mt", UID: "u-mm", Name: "MM"},
		{Provider: store.ProviderTrae, Token: "tt", UID: "u-tr", Name: "TR"},
	}
	scanID := cacheScan("all", "", cands)
	// 只勾选第 0 个 → 只有它影响账号库
	rep := svc.ImportCandidates(scanID, []int{0})
	if len(rep.Imported) != 1 {
		t.Fatalf("只应导入 1 个，got %v", rep.Imported)
	}
	if _, ok := svc.Store.FindAccountByProviderUID(store.ProviderMiniMax, "u-mm"); ok {
		t.Error("未勾选的候选不得入库（修复「选了位置就全部导入」的回归）")
	}
	if _, ok := svc.Store.FindAccountByProviderUID(store.ProviderTrae, "u-tr"); ok {
		t.Error("未勾选的 Trae 候选不得入库")
	}
	if _, ok := svc.Store.FindAccountByProviderUID(store.ProviderWorkBuddy, "u-sel"); !ok {
		t.Error("勾选的候选应入库（验证失败也保留可见）")
	}
	// 错误 scanID → 明确报错不静默
	rep2 := svc.ImportCandidates("bad-id", []int{0})
	if len(rep2.Errors) == 0 {
		t.Error("过期/错误扫描 ID 应报错")
	}
}

func TestEmbedLoginSpecs(t *testing.T) {
	// AutoClaw：内嵌窗口支持；URL 必须是 autoglm 站点（登录态写入目标域）
	if !SupportedEmbedLogin(store.ProviderAutoClaw) {
		t.Error("autoclaw 应支持内嵌登录")
	}
	if SupportedEmbedLogin(store.ProviderWorkBuddy) {
		t.Error("workbuddy 不支持内嵌窗口（走官方授权页 wb_login_start）")
	}
	spec, err := EmbedLoginSpec(store.ProviderAutoClaw)
	if err != nil {
		t.Fatal(err)
	}
	if spec.URL != "https://autoglm.zhipuai.cn/" {
		t.Errorf("登录入口 URL = %s", spec.URL)
	}
	if _, err = EmbedLoginSpec(store.ProviderDoubao); err == nil {
		t.Error("不支持的线应报错")
	}
}

func TestWbRefreshInvalidatedMarksRelogin(t *testing.T) {
	// storeWbSession 对「过期候选 + 无 refresh」→ 直接 needs_relogin 停用（不尝试网络）
	svc, _, _ := newTestService(t)
	c := candProvider{
		Provider:    store.ProviderWorkBuddy,
		Token:       wbJWT("u-exp", time.Now().Add(-time.Hour)),
		UID:         "u-exp",
		Name:        "Expired",
		ExpiresAt:   time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
		Host:        "www.codebuddy.cn",
		SourcePath:  "hist.info",
		SessionType: "history",
	}
	name, err := svc.storeWbSession(wbCtx(), c)
	if err != nil {
		t.Fatal(err)
	}
	a, ok := svc.Store.FindAccountByProviderUID(store.ProviderWorkBuddy, "u-exp")
	if !ok {
		t.Fatal("过期候选应入库保留可见")
	}
	if a.Enabled {
		t.Error("过期候选（无 refresh）必须 Enabled=false")
	}
	if st := AccountEffectiveState(a); st != "needs_relogin" {
		t.Errorf("state = %s, want needs_relogin", st)
	}
	if name == "" {
		t.Error("应返回显示名")
	}
}
