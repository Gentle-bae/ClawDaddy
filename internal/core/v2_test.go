package core

// ─── v2 新增功能集成测试 ───
//
// 覆盖：浏览器登录入库路径（VerifyAndStore）、按 UID 去重、导入导出往返（密码加密）、
// task-complete 签到兜底、签到台账兜底、短信登录设备派生。

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"clawdaddy/internal/api"
	"clawdaddy/internal/store"
)

// noCardMock 无签到卡片（asset-operation 不下发）→ 触发 task-complete 兜底路径。
type noCardMock struct {
	ts        *httptest.Server
	mu        sync.Mutex
	completed bool
	ledgerDay string
}

func newNoCardMock(t *testing.T) *noCardMock {
	m := &noCardMock{}
	mux := http.NewServeMux()
	env := func(w http.ResponseWriter, data string) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0,"msg":"ok","data":` + data + `}`))
	}
	authOK := func(r *http.Request) bool { return strings.HasPrefix(r.Header.Get("Authorization"), "Bearer eyJ") }
	mux.HandleFunc("/userapi/v1/user-profile", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(r) {
			_, _ = w.Write([]byte(`{"code":410000}`))
			return
		}
		env(w, `{"user_id":200,"phone":"195****0002","nickname":"乙"}`)
	})
	mux.HandleFunc("/agent-assetmgr/api/v2/wallets", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(r) {
			_, _ = w.Write([]byte(`{"code":410000}`))
			return
		}
		env(w, `{"total_balance":7700,"wallets":[]}`)
	})
	mux.HandleFunc("/asset-operation/api/v1/checkin/card", func(w http.ResponseWriter, r *http.Request) {
		// 卡片不可见 → 触发兜底
		env(w, `{"card_visible":false}`)
	})
	mux.HandleFunc("/autoclaw-proxy/proxy/autoclaw-task-complete", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(r) {
			_, _ = w.Write([]byte(`{"code":410000}`))
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["task_id"] != "daily_signin" {
			_, _ = w.Write([]byte(`{"code":400001,"msg":"bad task"}`))
			return
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.completed {
			env(w, `{"already_completed":true,"reward_points":200}`)
			return
		}
		m.completed = true
		m.ledgerDay = time.Now().In(cstZone()).Format("2006-01-02")
		env(w, `{"success":true,"reward_points":200,"continuous_days":3}`)
	})
	mux.HandleFunc("/agent-assetmgr/api/v1/ledgers_std", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		day := m.ledgerDay
		m.mu.Unlock()
		if day == "" {
			env(w, `{"entries":[]}`)
			return
		}
		env(w, fmt.Sprintf(`{"entries":[{"id":"l1","amount":200,"description":"每日签到","occurred_at":"%sT01:06:00+08:00"}]}`, day))
	})
	m.ts = httptest.NewServer(mux)
	t.Cleanup(m.ts.Close)
	return m
}

func TestTaskCompleteFallback(t *testing.T) {
	t.Setenv("CLAWDADDY_HOME", t.TempDir())
	m := newNoCardMock(t)
	box, _ := store.NewSecretBox()
	st, err := store.Open(box)
	if err != nil {
		t.Fatal(err)
	}
	svc := New(st, func(string, string, string) {}, func(string, any) {})
	defer svc.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := svc.addAccountWithAccel(ctx, AddAccountInput{Token: "eyJtok.en." + t.Name()}, m.ts.URL, m.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	out := svc.CheckinAccount(res.Account.ID, false)
	if out.Status != "ok" || out.Amount != 200 {
		t.Fatalf("task-complete 兜底失败: %+v", out)
	}
	// 第二次 → already
	out2 := svc.CheckinAccount(res.Account.ID, true)
	if out2.Status != "already" {
		t.Fatalf("第二次应为 already: %+v", out2)
	}
}

// ─── VerifyAndStore：浏览器登录入库 + UID 去重 ───

func TestVerifyAndStoreAndDedupe(t *testing.T) {
	svc, m, _ := newTestService(t)
	// HostOverride 指向 mock（VerifyAndStore 走 detectHostForRegion）
	override := m.ts.URL
	_ = svc.Store.WithSettings(func(cfg *store.Settings) { cfg.HostOverride = override })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// 模拟浏览器捕获到的 token（JWT 带 device_id claim 的形态不模拟——mock 不校验）
	tok := "eyJcapture.token.value"
	name, err := svc.VerifyAndStore(ctx, tok, "", "", "browser")
	if err != nil {
		t.Fatalf("首次入库失败: %v", err)
	}
	if name != "甲" {
		t.Fatalf("昵称取自 profile: %q", name)
	}
	accs := svc.Store.GetAccounts()
	if len(accs) != 1 {
		t.Fatalf("应有 1 个账号，got %d", len(accs))
	}
	a1 := accs[0]
	if a1.Source != "browser" {
		t.Fatalf("source 应为 browser: %q", a1.Source)
	}
	// 同 UID 再来一次（mock user_id=100 固定）→ 原位更新，不重复建卡
	name2, err := svc.VerifyAndStore(ctx, "eyJcapture.token.value2", "", "", "browser")
	if err != nil {
		t.Fatalf("二次入库失败: %v", err)
	}
	accs = svc.Store.GetAccounts()
	if len(accs) != 1 {
		t.Fatalf("UID 去重失败：应有 1 个账号，got %d", len(accs))
	}
	if name2 != name {
		t.Fatalf("更新路径应返回原账号名: %q vs %q", name2, name)
	}
	// token 已更新为第二次的值
	tok2, err := store.OpenText(svc.Store.Box(), accs[0].Token)
	if err != nil || tok2 != "eyJcapture.token.value2" {
		t.Fatalf("凭据应被原位更新: %q %v", tok2, err)
	}
}

// ─── 导入导出往返 ───

func TestTransferRoundtrip(t *testing.T) {
	svc, m, _ := newTestService(t)
	if _, err := addViaMock(svc, m, "账号甲"); err != nil {
		t.Fatal(err)
	}
	if _, err := addViaMock(svc, m, "账号乙"); err != nil {
		t.Fatal(err)
	}
	text, err := svc.ExportAccounts("test-pass")
	if err != nil {
		t.Fatalf("导出失败: %v", err)
	}
	if !strings.HasPrefix(text, "CLAWDADDY-EXPORT-V1:") {
		t.Fatal("导出文本缺格式头")
	}
	if strings.Contains(text, "eyJtoken") {
		t.Fatal("导出文本不应包含明文 token")
	}

	// 新服务（新数据目录）导入
	t.Setenv("CLAWDADDY_HOME", t.TempDir())
	box, _ := store.NewSecretBox()
	st, err := store.Open(box)
	if err != nil {
		t.Fatal(err)
	}
	svc2 := New(st, func(string, string, string) {}, func(string, any) {})
	defer svc2.Close()
	// HostOverride 指向同一 mock（导入验证走它）
	_ = svc2.Store.WithSettings(func(cfg *store.Settings) { cfg.HostOverride = m.ts.URL })

	n, names, err := svc2.ImportAccounts(text, "test-pass")
	if err != nil {
		t.Fatalf("导入失败: %v", err)
	}
	if n != 2 {
		t.Fatalf("应处理 2 个导出条目，got %d (%v)", n, names)
	}
	// mock 两条账号同 UID（user_id=100）→ VerifyAndStore 按 UID 原位合并是设计行为
	accs := svc2.Store.GetAccounts()
	if len(accs) != 1 {
		t.Fatalf("同 UID 导入应合并为 1 行，got %d", len(accs))
	}
	tok, err := store.OpenText(svc2.Store.Box(), accs[0].Token)
	if err != nil || tok == "" {
		t.Fatalf("凭据应恢复: %q %v", tok, err)
	}
	// 密码错误 → 明确报错
	if _, _, err := svc2.ImportAccounts(text, "wrong"); err == nil || !strings.Contains(err.Error(), "解密失败") {
		t.Fatalf("错误密码应报解密失败: %v", err)
	}
}

// ─── 短信登录设备派生稳定性 ───

func TestSmsDeviceIDStable(t *testing.T) {
	d1 := smsDeviceID()
	d2 := smsDeviceID()
	if d1 == "" || d1 != d2 {
		t.Fatalf("短信线 device_id 应机器级稳定: %q vs %q", d1, d2)
	}
	if len(d1) != 64 {
		t.Fatalf("device_id 应为 64 hex，got %d", len(d1))
	}
}

// ─── 本机导入：空环境报告 ───

func TestImportLocalEmptyEnvironment(t *testing.T) {
	svc, _, _ := newTestService(t)
	// 彻底隔离本机目录（APPDATA/XDG/HOME 全指向空临时目录）
	tmp := t.TempDir()
	t.Setenv("APPDATA", tmp)
	t.Setenv("XDG_CONFIG_HOME", tmp)
	t.Setenv("HOME", tmp)
	t.Setenv("LOCALAPPDATA", tmp)
	rep := svc.ImportLocal()
	if rep.Found != 0 {
		t.Fatalf("空环境不应导入任何账号: %+v", rep)
	}
	if len(rep.Errors) == 0 {
		t.Fatalf("空环境应有提示: %+v", rep)
	}
}

// ─── 邀请码解析 ───

func TestParseInviteWrapped(t *testing.T) {
	// 真实响应把四块内容包一层 data.status（CreditDaddy 实测）
	raw := []byte(`{"status":{"activity":{"enabled":true,"status":"active","bind_inviter_reward_amount":1000,"bind_inviter_reward_limit":15,"bind_invitee_reward_amount":0,"ends_at":1760000000},"share":{"invite_code":"ABC123","can_share":true},"bind":{"status":"unbound","can_bind":true},"stats":{"bind_reward_limit":15,"remaining_bind_reward_count":15,"rewarded_bind_count":0,"invited_count":0}}}`)
	info := api.ParseInvite(raw)
	if info.MyCode != "ABC123" {
		t.Fatalf("myCode = %q", info.MyCode)
	}
	if !info.ActivityOn || info.ActivitySt != "active" {
		t.Fatalf("activity = %v/%q", info.ActivityOn, info.ActivitySt)
	}
	if info.InviterReward != 1000 || info.RewardLimit != 15 {
		t.Fatalf("reward = %d/%d", info.InviterReward, info.RewardLimit)
	}
	if !info.CanBind {
		t.Fatal("canBind 应为 true")
	}
}

func TestSignedInTodayLedger(t *testing.T) {
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	today := "2026-12-08T01:06:00+08:00"
	lp := &api.LedgerPage{Entries: []api.LedgerEntry{{Amount: 200, Description: "每日签到", OccurredAt: today}}}
	if !api.SignedInToday(lp, now) {
		t.Fatal("当日台账应判定已签")
	}
	lp2 := &api.LedgerPage{Entries: []api.LedgerEntry{{Amount: 200, Description: "每日签到", OccurredAt: "2026-12-07T01:06:00+08:00"}}}
	if api.SignedInToday(lp2, now) {
		t.Fatal("隔日台账不应判定已签")
	}
	lp3 := &api.LedgerPage{Entries: []api.LedgerEntry{{Amount: 300, Description: "每日签到奖励", OccurredAt: today}}}
	if api.SignedInToday(lp3, now) {
		t.Fatal("「每日签到奖励」（连签加成）不应误判为签到行")
	}
	lp4 := &api.LedgerPage{Entries: []api.LedgerEntry{{Amount: -100, Description: "每日签到", OccurredAt: today}}}
	if api.SignedInToday(lp4, now) {
		t.Fatal("debit 行不应判定为签到")
	}
}
