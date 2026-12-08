package core

// ─── 本轮修复回归测试（规范 §7.2：每个根因"修复前复现 → 修复后验证"） ───
//
// 覆盖：
//   1. 验证失败分类（Classify 各分支）
//   2. storeUnverified 分类入库：needs_relogin → Enabled=false 不参与自动签到
//   3. WorkBuddy 历史会话不覆盖账号库最新凭据（合并保护）
//   4. CheckinAll 跳过 needs_relogin/expired 账号
//   5. parseISOTime 两种形态
//   6. AccountEffectiveState 状态机派生
//   7. candProvider 元数据归一（sourcePath/sessionType/host 进 Meta）

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"testing"
	"time"

	"clawdaddy/internal/store"
)

func TestClassifyErrors(t *testing.T) {
	cases := []struct {
		msg  string
		want VerifyClass
	}{
		{"MiniMax 凭据已失效 (401)", ClassNeedsRelogin},
		{"WorkBuddy 凭据链已被服务端作废，等待重新登录", ClassNeedsRelogin},
		{"token 验证失败（code=401 请先登录）", ClassNeedsRelogin},
		{"豆包会话已失效，请重新粘贴 cookie 捕获", ClassNeedsRelogin},
		{"invalid_grant: refresh token 已被使用", ClassNeedsRelogin},
		{"Get \"https://agent.minimax.cn/...\": EOF", ClassNetworkError},
		{"网络错误：dial tcp: connection refused", ClassNetworkError},
		{"context deadline exceeded", ClassNetworkError},
		{"HTTP 429: too many requests", ClassRateLimited},
		{"积分任务为 AutoClaw 线独占功能（不支持）", ClassUnsupported},
	}
	for _, c := range cases {
		if got := Classify(errors.New(c.msg)); got != c.want {
			t.Errorf("Classify(%q) = %s, want %s", c.msg, got, c.want)
		}
	}
	if Classify(nil) != "" {
		t.Error("Classify(nil) 应为空")
	}
	if !ClassNeedsRelogin.BlocksAutoCheckin() || !ClassExpired.BlocksAutoCheckin() {
		t.Error("needs_relogin/expired 必须禁止自动签到")
	}
	// 实测 BUG-K 口径：导入验证未通过（含暂时性失败）一律停用，不参与自动签到
	if !ClassNetworkError.BlocksAutoCheckin() || !ClassRateLimited.BlocksAutoCheckin() {
		t.Error("未验证成功的候选（含 network_error/rate_limited）不得参与自动签到（BUG-K）")
	}
}

func TestStoreUnverifiedDisablesNeedsRelogin(t *testing.T) {
	svc, _, _ := newTestService(t)
	c := candProvider{
		Provider:  store.ProviderWorkBuddy,
		Token:     "x",
		UID:       "uid-old",
		Name:      "Ace",
		ExpiresAt: time.Now().Add(-24 * time.Hour).UTC().Format(time.RFC3339),
	}
	kept := svc.storeUnverified(c, errors.New("WorkBuddy 凭据链已被服务端作废"))
	if kept == "" {
		t.Fatal("候选应入库保留（可见性）")
	}
	a, ok := svc.Store.FindAccountByProviderUID(store.ProviderWorkBuddy, "uid-old")
	if !ok {
		t.Fatal("账号未入库")
	}
	if a.Enabled {
		t.Error("needs_relogin 候选必须 Enabled=false（不参与自动签到）")
	}
	if a.LastResult == nil || a.LastResult.Status != string(ClassNeedsRelogin) {
		t.Errorf("LastResult.Status = %+v, want needs_relogin", a.LastResult)
	}
	if st := AccountEffectiveState(a); st != "needs_relogin" {
		t.Errorf("EffectiveState = %s, want needs_relogin", st)
	}
	// 同 UID 重复导入失败：不覆盖凭据，仍停用
	c2 := candProvider{Provider: store.ProviderWorkBuddy, Token: "y", UID: "uid-old", Name: "Ace"}
	kept2 := svc.storeUnverified(c2, errors.New("HTTP 401"))
	if kept2 == "" {
		t.Fatal("第二次导入应返回已有账号")
	}
	a2, _ := svc.Store.FindAccountByProviderUID(store.ProviderWorkBuddy, "uid-old")
	if a2.Enabled {
		t.Error("重复导入失败后必须保持停用")
	}
	// 网络类失败：也停用（实测 BUG-K：未验证成功的账号不参与自动签到；
	// 手动「刷新额度」成功后 markVerifiedIfPending 自动复启用）
	c3 := candProvider{Provider: store.ProviderMiniMax, Token: "m", UID: "mm-1", Name: "MM"}
	svc.storeUnverified(c3, errors.New("Get https://agent.minimax.cn: EOF"))
	a3, _ := svc.Store.FindAccountByProviderUID(store.ProviderMiniMax, "mm-1")
	if a3.Enabled {
		t.Error("network_error 候选必须 Enabled=false（BUG-K：未验证成功不参与调度）")
	}
	if st := AccountEffectiveState(a3); st != "network_error" {
		t.Errorf("network_error 候选有效状态 = %s, want network_error", st)
	}
}

// wbJWT 构造 CodeBuddy 形态的 JWT（iss → www.codebuddy.cn；不验签，仅自证）。
func wbJWT(uid string, exp time.Time) string {
	b64 := func(m map[string]any) string {
		b, _ := json.Marshal(m)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	head := b64(map[string]any{"alg": "RS256", "typ": "JWT"})
	body := b64(map[string]any{"iss": "https://www.codebuddy.cn", "sub": uid, "exp": exp.Unix(), "name": "bae"})
	return head + "." + body + ".sig"
}

func TestWbMergeProtection(t *testing.T) {
	svc, _, _ := newTestService(t)
	// 账号库：最新凭据（expires 未来）
	newer := store.Account{
		ID:        "acc-1",
		Name:      "bae",
		Provider:  store.ProviderWorkBuddy,
		Token:     mustSeal(svc, wbJWT("uid-bae", time.Now().Add(24*time.Hour))),
		UID:       "uid-bae",
		ExpiresAt: time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
		Enabled:   true,
	}
	if err := svc.Store.PutAccount(newer); err != nil {
		t.Fatal(err)
	}
	// 本机历史会话候选（expires 过去）
	hist := candProvider{
		Provider:    store.ProviderWorkBuddy,
		Token:       wbJWT("uid-bae", time.Now().Add(-72*time.Hour)),
		Refresh:     "ref-old",
		UID:         "uid-bae",
		Name:        "bae",
		ExpiresAt:   time.Now().Add(-72 * time.Hour).UTC().Format(time.RFC3339),
		Host:        "www.codebuddy.cn",
		SourcePath:  "C:\\auth\\workbuddy-desktop.2026-09-21.info",
		SessionType: "history",
		Detail:      "WorkBuddy(国内版)：bae（历史会话）",
	}
	name, err := svc.storeWbSession(wbCtx(), hist)
	if err != nil {
		t.Fatal(err)
	}
	if name != "bae" {
		t.Fatalf("name = %s", name)
	}
	a, _ := svc.Store.FindAccountByProviderUID(store.ProviderWorkBuddy, "uid-bae")
	tok, _ := store.OpenText(svc.Store.Box(), a.Token)
	wantNew := wbJWT("uid-bae", time.Now().Add(24*time.Hour))
	if tok != wantNew {
		t.Errorf("历史会话覆盖了最新凭据！token 前缀 = %.40s…, want %.40s…", tok, wantNew)
	}
	if a.ExpiresAt != newer.ExpiresAt {
		t.Errorf("ExpiresAt 被历史快照覆盖：%s", a.ExpiresAt)
	}
	// 更新的候选可以覆盖
	future := hist
	future.Token = wbJWT("uid-bae", time.Now().Add(48*time.Hour))
	future.ExpiresAt = time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
	if _, err := svc.storeWbSession(wbCtx(), future); err != nil {
		t.Fatal(err)
	}
	a2, _ := svc.Store.FindAccountByProviderUID(store.ProviderWorkBuddy, "uid-bae")
	tok2, _ := store.OpenText(svc.Store.Box(), a2.Token)
	if tok2 != future.Token {
		t.Errorf("更新候选未被采纳：token 前缀 = %.40s…", tok2)
	}
	if a2.Host != "www.codebuddy.cn" {
		t.Errorf("Host 未落库：%q", a2.Host)
	}
	if got := metaStr(a2, "sourcePath"); got != hist.SourcePath {
		t.Errorf("sourcePath 未落库：%q", got)
	}
}

func TestCheckinAllSkipsRelogin(t *testing.T) {
	svc, _, _ := newTestService(t)
	disabled := store.Account{
		ID: "acc-dead", Name: "dead", Provider: store.ProviderWorkBuddy,
		Token: mustSeal(svc, "x"), UID: "u-dead", Enabled: false,
		LastResult: &store.Result{Status: "needs_relogin", Message: "作废", At: store.NowISO()},
	}
	expiredEnabled := store.Account{
		ID: "acc-exp", Name: "expired-but-enabled", Provider: store.ProviderWorkBuddy,
		Token: mustSeal(svc, "x"), UID: "u-exp", Enabled: true,
		LastResult: &store.Result{Status: "token_expired", Message: "过期", At: store.NowISO()},
	}
	_ = svc.Store.PutAccount(disabled)
	_ = svc.Store.PutAccount(expiredEnabled)
	outs := svc.CheckinAll(false, true)
	for _, o := range outs {
		if o.AccountID == "acc-dead" {
			t.Error("停用账号不应出现在签到轮（连跳过记录都不需要）")
		}
		if o.AccountID == "acc-exp" && o.Status != "needs_relogin" {
			t.Errorf("过期账号应跳过并标记 needs_relogin，got %s", o.Status)
		}
	}
	found := false
	for _, o := range outs {
		if o.AccountID == "acc-exp" {
			found = true
		}
	}
	if !found {
		t.Error("过期账号应有跳过记录（用户可见）")
	}
}

func TestParseISOTime(t *testing.T) {
	iso := time.Now().UTC().Format(time.RFC3339)
	if parseISOTime(iso).IsZero() {
		t.Error("RFC3339 解析失败")
	}
	ms := fmt_int64(time.Now().UnixMilli())
	if parseISOTime(ms).IsZero() {
		t.Error("毫秒时间戳解析失败")
	}
	if !parseISOTime("").IsZero() || !parseISOTime("garbage").IsZero() {
		t.Error("非法输入应返回零值")
	}
}

func TestNormalizeCandMeta(t *testing.T) {
	c := normalizeCandMeta(candProvider{
		Provider:    store.ProviderTrae,
		SourcePath:  "D:\\storage.json",
		SessionType: "current",
		Host:        "api.trae.cn",
	})
	if c.Meta["sourcePath"] != "D:\\storage.json" || c.Meta["sessionType"] != "current" || c.Meta["host"] != "api.trae.cn" {
		t.Errorf("元数据归一失败：%v", c.Meta)
	}
	// 已有值不覆盖
	c2 := normalizeCandMeta(candProvider{SourcePath: "X", Meta: map[string]any{"sourcePath": "KEEP"}})
	if c2.Meta["sourcePath"] != "KEEP" {
		t.Error("已有 sourcePath 不应被覆盖")
	}
}

func fmt_int64(v int64) string { return strconv.FormatInt(v, 10) }

// wbCtx WorkBuddy 入库测试上下文。
func wbCtx() context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	tc = cancel
	return ctx
}

var tc context.CancelFunc
