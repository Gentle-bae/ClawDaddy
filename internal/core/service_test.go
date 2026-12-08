package core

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

	"clawdaddy/internal/store"
)

// coreMock 极简 mock 服务端（口径同 internal/api 的 mock，独立实现避免测试耦合）。
type coreMock struct {
	ts       *httptest.Server
	mu       sync.Mutex
	claimed  map[string]bool // client_request_id 账本
	dayCount map[string]int
}

func newCoreMock(t *testing.T) *coreMock {
	m := &coreMock{claimed: map[string]bool{}, dayCount: map[string]int{}}
	mux := http.NewServeMux()
	env := func(w http.ResponseWriter, data string) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0,"msg":"ok","data":` + data + `}`))
	}
	unauth := func(w http.ResponseWriter) {
		_, _ = w.Write([]byte(`{"code":410000,"msg":"unauthenticated"}`))
	}
	authOK := func(r *http.Request) bool { return strings.HasPrefix(r.Header.Get("Authorization"), "Bearer eyJ") }

	mux.HandleFunc("/userapi/v1/user-profile", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(r) {
			unauth(w)
			return
		}
		env(w, `{"user_id":100,"phone":"195****0001","nickname":"甲","email":""}`)
	})
	mux.HandleFunc("/agent-assetmgr/api/v2/wallets", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(r) {
			unauth(w)
			return
		}
		env(w, `{"total_balance":5000,"wallets":[{"wallet_id":"d","wallet_scope":"daily","display_name":"每日","balance":3000},{"wallet_id":"m","wallet_scope":"monthly","display_name":"月度","balance":2000}]}`)
	})
	mux.HandleFunc("/asset-operation/api/v1/checkin/card", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(r) {
			unauth(w)
			return
		}
		m.mu.Lock()
		done := m.dayCount["today"] > 0
		m.mu.Unlock()
		st, cl := "unclaimed", 5100
		if done {
			st, cl = "claimed", 0
		}
		env(w, fmt.Sprintf(`{"biz_date":"%s","card_visible":true,"claim_status":"%s","total_claimable_amount":%d,`+
			`"daily":{"title":"每日签到","amount":100,"streak":{"current_streak_days":1,"tiers":[{"target_days":2,"amount":300,"claimed":false}]}}}`,
			time.Now().In(cstZone()).Format("2006-01-02"), st, cl))
	})
	mux.HandleFunc("/asset-operation/api/v1/checkin/claim", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(r) {
			unauth(w)
			return
		}
		var body struct {
			ClientRequestID string `json:"client_request_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		m.mu.Lock()
		defer m.mu.Unlock()
		biz := time.Now().In(cstZone()).Format("2006-01-02")
		if m.claimed[body.ClientRequestID] {
			env(w, `{"result":"success","biz_date":"`+biz+`","claimed_amount":5100,"items":[{"reward_source":"daily","amount":100,"replayed":true}]}`)
			return
		}
		if m.dayCount["today"] > 0 {
			_, _ = w.Write([]byte(`{"code":650304,"msg":"already_claimed"}`))
			return
		}
		m.claimed[body.ClientRequestID] = true
		m.dayCount["today"]++
		env(w, `{"result":"success","biz_date":"`+biz+`","claimed_amount":5100,"items":[{"reward_source":"daily","amount":100,"replayed":false}]}`)
	})
	mux.HandleFunc("/agent-assetmgr/api/v1/tasks/status", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(r) {
			unauth(w)
			return
		}
		env(w, `{"statuses":[{"task_code":"send_task","status":"completed"}],"tasks":[{"task_code":"send_task","description":"首次对话","reward_amount":50}]}`)
	})
	mux.HandleFunc("/agent-assetmgr/api/v1/identity-tasks/claim", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(r) {
			unauth(w)
			return
		}
		env(w, `{"task":{"status":"claim"},"already_claimed":false}`)
	})
	mux.HandleFunc("/userapi/v1/user-info", func(w http.ResponseWriter, r *http.Request) {
		env(w, `{"ok":true}`)
	})
	mux.HandleFunc("/userapi/v1/refresh", func(w http.ResponseWriter, r *http.Request) {
		env(w, `{"access_token":"eyJnew","refresh_token":"rr2","expires_in":604800}`)
	})
	m.ts = httptest.NewServer(mux)
	t.Cleanup(m.ts.Close)
	return m
}

func cstZone() *time.Location { return time.FixedZone("CST", 8*3600) }

// newTestService 构造测试服务（数据目录隔离、日志进内存）。
func newTestService(t *testing.T) (*Service, *coreMock, *[]string) {
	t.Helper()
	t.Setenv("CLAWDADDY_HOME", t.TempDir())
	m := newCoreMock(t)
	box, err := store.NewSecretBox()
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(box)
	if err != nil {
		t.Fatal(err)
	}
	var logs []string
	svc := New(st, func(level, tag, msg string) {
		logs = append(logs, level+"|"+tag+"|"+msg)
	}, func(string, any) {})
	svc.Now = func() time.Time { return time.Now() }
	t.Cleanup(svc.Close)
	return svc, m, &logs
}

func addViaMock(svc *Service, m *coreMock, name string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// mock host 探测：直接指向 mock server
	res, err := svc.addAccountWithAccel(ctx, AddAccountInput{Token: "eyJtoken.for." + name, Name: name}, m.ts.URL, m.ts.URL)
	if err != nil {
		return "", err
	}
	return res.Account.ID, nil
}

func TestAddAccountFlow(t *testing.T) {
	svc, m, _ := newTestService(t)
	id, err := addViaMock(svc, m, "账号甲")
	if err != nil {
		t.Fatal(err)
	}
	views := svc.ListAccounts()
	if len(views) != 1 {
		t.Fatalf("accounts = %d", len(views))
	}
	v := views[0]
	if v.ID != id || v.Name != "账号甲" || v.Phone != "195****0001" {
		t.Fatalf("view = %+v", v)
	}
	if v.TokenMasked == "" || strings.Contains(v.TokenMasked, "eyJtoken") {
		t.Fatalf("token mask wrong: %s", v.TokenMasked)
	}
	if v.Balance == nil || v.Balance.Total != 5000 || v.Balance.Daily != 3000 {
		t.Fatalf("balance = %+v", v.Balance)
	}
	if v.Host != m.ts.URL {
		t.Fatalf("host = %s", v.Host)
	}
}

func TestCheckinFullFlow(t *testing.T) {
	svc, m, logs := newTestService(t)
	id, _ := addViaMock(svc, m, "账号甲")

	out := svc.CheckinAccount(id, false)
	if out.Status != "ok" || out.Amount != 5100 {
		t.Fatalf("outcome = %+v", out)
	}
	// 本地日历已记账
	if got := svc.Store.ClaimedDay(id); got == "" {
		t.Fatal("claimed day not recorded")
	}
	// 第二次（手动）→ already（本地日历跳过）
	out2 := svc.CheckinAccount(id, false)
	if out2.Status != "already" {
		t.Fatalf("second outcome = %+v", out2)
	}
	// mock 状态已 claimed → 服务端口径也 already
	out3 := svc.CheckinAccount(id, true)
	if out3.Status != "already" {
		t.Fatalf("third outcome = %+v", out3)
	}
	found := false
	for _, l := range *logs {
		if strings.Contains(l, "领取成功") {
			found = true
		}
	}
	if !found {
		t.Fatalf("logs missing success entry: %v", *logs)
	}
	// 账号记录里 lastResult 已落
	a, _ := svc.Store.FindAccount(id)
	if a.LastResult == nil || a.LastResult.Amount != 5100 && a.LastResult.Status != "already" {
		t.Fatalf("lastResult = %+v", a.LastResult)
	}
}

func TestCheckinAllSkipsDone(t *testing.T) {
	svc, m, _ := newTestService(t)
	id, _ := addViaMock(svc, m, "账号甲")
	_ = svc.CheckinAccount(id, false)
	outs := svc.CheckinAll(false, true)
	status := map[string]string{}
	for _, o := range outs {
		status[o.AccountID] = o.Status
	}
	if status[id] != "skipped" {
		t.Fatalf("skip not applied: %+v", outs)
	}
}

func TestRefreshFlow(t *testing.T) {
	svc, m, _ := newTestService(t)
	id, _ := addViaMock(svc, m, "账号甲")
	if err := svc.RefreshAccount(id); err != nil {
		t.Fatal(err)
	}
	a, _ := svc.Store.FindAccount(id)
	if a.Balance == nil || a.Balance.Total != 5000 {
		t.Fatalf("balance = %+v", a.Balance)
	}
	// tasks 快照已存（send_task completed）
	found := false
	for _, tk := range a.Tasks {
		if tk.Code == "send_task" && tk.Completed {
			found = true
		}
	}
	if !found {
		t.Fatalf("tasks = %+v", a.Tasks)
	}
}

func TestTaskClaimGuard(t *testing.T) {
	svc, m, _ := newTestService(t)
	id, _ := addViaMock(svc, m, "账号甲")
	msg, err := svc.TaskClaim(id, "send_task")
	if err != nil || msg == "" {
		t.Fatalf("claim ok-task: %v %v", msg, err)
	}
	// 未完成任务 → 拒绝（mock 里没有该任务码 → “任务不存在”；换成未完成口径再断言）
	if _, err := svc.TaskClaim(id, "mobile_app"); err == nil {
		t.Fatal("claim pending task must fail")
	}
}

func TestSetActiveAndDelete(t *testing.T) {
	svc, m, _ := newTestService(t)
	id1, _ := addViaMock(svc, m, "账号甲")
	id2, _ := addViaMock(svc, m, "账号乙")
	_ = svc.SetActive(id2)
	if cfg := svc.Store.GetSettings(); cfg.ActiveID != id2 {
		t.Fatal("active not set")
	}
	views := svc.ListAccounts()
	activeCount := 0
	for _, v := range views {
		if v.Active {
			activeCount++
		}
	}
	if activeCount != 1 {
		t.Fatalf("active count = %d", activeCount)
	}
	if !svc.DeleteAccount(id1) {
		t.Fatal("delete failed")
	}
	if len(svc.ListAccounts()) != 1 {
		t.Fatal("delete not applied")
	}
}

func TestSchedulerDailyMode(t *testing.T) {
	svc, m, _ := newTestService(t)
	_, _ = addViaMock(svc, m, "账号甲")
	// mode daily，时间设为 1 分钟后 → delay > 0 且 < 2 分钟
	_ = svc.Store.WithSettings(func(cfg *store.Settings) {
		cfg.AutoCheckin = true
		cfg.Mode = "daily"
		cfg.JitterMinutes = 0
		now := time.Now().In(cstZone()).Add(time.Minute)
		cfg.DailyAt = now.Format("15:04")
	})
	sc := NewScheduler(svc)
	defer sc.Stop()
	d := sc.computeDelay(svc.Store.GetSettings())
	if d <= 0 || d > 2*time.Minute {
		t.Fatalf("daily delay = %v", d)
	}
	// 已过时间点 → 明天
	_ = svc.Store.WithSettings(func(cfg *store.Settings) {
		now := time.Now().In(cstZone()).Add(-time.Minute)
		cfg.DailyAt = now.Format("15:04")
	})
	d2 := sc.computeDelay(svc.Store.GetSettings())
	if d2 <= 23*time.Hour || d2 > 24*time.Hour+time.Minute {
		t.Fatalf("next-day delay = %v", d2)
	}
	// interval 模式
	_ = svc.Store.WithSettings(func(cfg *store.Settings) {
		cfg.Mode = "interval"
		cfg.IntervalMin = 120
		cfg.JitterMinutes = 5
	})
	d3 := sc.computeDelay(svc.Store.GetSettings())
	if d3 < 120*time.Minute || d3 > 126*time.Minute {
		t.Fatalf("interval delay = %v", d3)
	}
}

func TestTokenRefreshOnExpiry(t *testing.T) {
	svc, m, _ := newTestService(t)
	id, _ := addViaMock(svc, m, "账号甲")
	// 把账号 token 改成坏 token（无 refresh）→ card 读取应报 unauth
	_ = svc.Store.WithAccounts(func(list []store.Account) []store.Account {
		for i := range list {
			if list[i].ID == id {
				sealed, _ := store.SealText(svc.Store.Box(), "bad-token")
				list[i].Token = sealed
			}
		}
		return list
	})
	out := svc.CheckinAccount(id, false)
	if out.Status != "token_expired" && out.Status != "failed" {
		t.Fatalf("outcome = %+v", out)
	}
	// 配上 refresh_token（mock 会成功发放新 token）→ 自动续期成功后正常领取
	_ = svc.Store.WithAccounts(func(list []store.Account) []store.Account {
		for i := range list {
			if list[i].ID == id {
				sealed, _ := store.SealText(svc.Store.Box(), "rr-valid")
				list[i].RefreshToken = sealed
			}
		}
		return list
	})
	out2 := svc.CheckinAccount(id, false)
	if out2.Status != "ok" {
		t.Fatalf("after refresh outcome = %+v", out2)
	}
}
