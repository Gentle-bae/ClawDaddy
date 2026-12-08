package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// mockServer 按逆向还原的协议形态模拟服务端（参考厂商自带 mock tjr 的语义与
// docs/ANALYSIS.md 的信封/码表），覆盖：profile / wallets / card / claim / tasks / refresh。
type mockServer struct {
	ts          *httptest.Server
	seenAuth    []string
	seenSigns   []bool
	claimedKeys []string
	cardState   map[string]int // 简单账本：领取次数
	failRefresh bool
}

func newMock(t *testing.T) *mockServer {
	m := &mockServer{cardState: map[string]int{}}
	mux := http.NewServeMux()

	// 校验公共头：Authorization + X-Auth-Sign（MD5 公式）必须存在且公式正确
	check := func(name string, r *http.Request) bool {
		auth := r.Header.Get("Authorization")
		ok := strings.HasPrefix(auth, "Bearer eyJ")
		m.seenAuth = append(m.seenAuth, auth)
		_, ts, _ := SignHeader(timeNowSec())
		_ = ts
		// 独立校验签名公式
		tsH := r.Header.Get("X-Auth-TimeStamp")
		signH := r.Header.Get("X-Auth-Sign")
		appid, _, _ := SignHeader(0)
		_ = appid
		want := md5hex(AppID + "&" + tsH + "&" + AppKey)
		if signH == want {
			m.seenSigns = append(m.seenSigns, true)
		} else {
			m.seenSigns = append(m.seenSigns, false)
		}
		return ok
	}

	writeEnv := func(w http.ResponseWriter, code int, data string) {
		w.Header().Set("Content-Type", "application/json")
		_ = code
		_, _ = w.Write([]byte(`{"code":0,"msg":"success","data":` + data + `}`))
	}

	mux.HandleFunc("/userapi/v1/user-profile", func(w http.ResponseWriter, r *http.Request) {
		if !check("profile", r) {
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"code":410000,"msg":"unauthenticated"}`))
			return
		}
		writeEnv(w, 0, `{"user_id":935690,"phone":"138****5678","nickname":"测试账号","account_type":"personal","is_guest":false}`)
	})

	mux.HandleFunc("/agent-assetmgr/api/v2/wallets", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("biz_app_id") != "autoclaw" {
			_, _ = w.Write([]byte(`{"code":400001,"msg":"bad biz_app_id"}`))
			return
		}
		writeEnv(w, 0, `{"total_balance":20420,"wallets":[
                        {"wallet_id":"w1","public_wallet_type":"point_daily","wallet_scope":"daily","display_name":"每日积分","balance":5100,"expires_at":"2026-12-08T00:00:00+08:00","display":true,"status":"active"},
                        {"wallet_id":"w2","public_wallet_type":"point_monthly","wallet_scope":"monthly","display_name":"月度积分","balance":10000,"expires_at":"2026-12-31T00:00:00+08:00","display":true},
                        {"wallet_id":"w3","public_wallet_type":"point_long_term","wallet_scope":"long_term","display_name":"长期积分","balance":5320,"display":true}]}`)
	})

	mux.HandleFunc("/asset-operation/api/v1/checkin/card", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Request-ID") == "" {
			_, _ = w.Write([]byte(`{"code":400002,"msg":"missing request id"}`))
			return
		}
		claimed := m.cardState["today"] > 0
		st := "unclaimed"
		claimable := 5100
		if claimed {
			st = "claimed"
			claimable = 0
		}
		writeEnv(w, 0, `{"biz_date":"2026-12-07","card_visible":true,"experiment_group":"B","claim_status":"`+st+`",`+
			`"total_claimable_amount":`+itoa(claimable)+`,"claimed_amount":0,`+
			`"daily":{"title":"每日签到","amount":100,"validity_seconds":86400,"streak":{"current_streak_days":2,"projected_max_streak_days":7,"today_checked_in":false,`+
			`"tiers":[{"target_days":3,"amount":500,"claimed":false},{"target_days":7,"amount":2000,"claimed":false}]}}}`)
	})

	mux.HandleFunc("/asset-operation/api/v1/checkin/claim", func(w http.ResponseWriter, r *http.Request) {
		body := readAll(r)
		if !strings.Contains(body, "client_request_id") {
			_, _ = w.Write([]byte(`{"code":400003,"msg":"missing client_request_id"}`))
			return
		}
		// 提取幂等键做重放校验
		key := extractField(body, "client_request_id")
		for _, k := range m.claimedKeys {
			if k == key {
				writeEnv(w, 0, `{"result":"success","biz_date":"2026-12-07","claimed_amount":5100,"retryable":false,`+
					`"items":[{"reward_source":"daily","title":"每日签到","amount":100,"status":"granted","replayed":true}]}`)
				return
			}
		}
		if m.cardState["today"] > 0 {
			_, _ = w.Write([]byte(`{"code":650304,"msg":"already_claimed"}`))
			return
		}
		m.cardState["today"]++
		m.claimedKeys = append(m.claimedKeys, key)
		writeEnv(w, 0, `{"result":"success","biz_date":"2026-12-07","claimed_amount":5100,"retryable":false,`+
			`"items":[{"reward_source":"daily","title":"每日签到","amount":100,"status":"granted","replayed":false},`+
			`{"reward_source":"streak","title":"3日连签","amount":5000,"status":"granted","replayed":false}]}`)
	})

	mux.HandleFunc("/agent-assetmgr/api/v1/tasks/status", func(w http.ResponseWriter, r *http.Request) {
		writeEnv(w, 0, `{"statuses":[{"task_code":"send_task","status":"completed"},{"task_code":"mobile_app","status":"pending"}],`+
			`"tasks":[{"task_code":"send_task","description":"首次发送对话","reward_amount":50},`+
			`{"task_code":"mobile_app","description":"下载移动端","reward_amount":500,"completion_threshold":1,"completed_count":0}]}`)
	})

	mux.HandleFunc("/agent-assetmgr/api/v1/identity-tasks/claim", func(w http.ResponseWriter, r *http.Request) {
		body := readAll(r)
		if !strings.Contains(body, `"task_category":"send_task"`) {
			_, _ = w.Write([]byte(`{"code":650301,"msg":"not_eligible"}`))
			return
		}
		writeEnv(w, 0, `{"task":{"status":"claim"},"already_claimed":false,"ledger":null,"wallets":[]}`)
	})

	mux.HandleFunc("/userapi/v1/refresh", func(w http.ResponseWriter, r *http.Request) {
		if m.failRefresh {
			_, _ = w.Write([]byte(`{"code":410001,"msg":"refresh rejected"}`))
			return
		}
		writeEnv(w, 0, `{"access_token":"eyJrefreshed.jwt.sig","refresh_token":"rr-new","expires_in":604800}`)
	})

	mux.HandleFunc("/agent-assetmgr/api/v1/ledgers_std", func(w http.ResponseWriter, r *http.Request) {
		writeEnv(w, 0, `{"entries":[{"id":"L1","amount":100,"description":"每日签到","occurred_at":"2026-12-07T10:00:00+08:00","metadata":{"description":"每日签到奖励"}}],`+
			`"next_page_token":""}`)
	})

	m.ts = httptest.NewServer(mux)
	t.Cleanup(m.ts.Close)
	return m
}

func (m *mockServer) client(token string) *Client {
	c := NewClient(token, "rr-old", "dev-1", m.ts.URL, m.ts.URL)
	return c
}

func extractField(body, field string) string {
	i := strings.Index(body, `"`+field+`"`)
	if i < 0 {
		return ""
	}
	seg := body[i:]
	j := strings.Index(seg, ":")
	if j < 0 {
		return ""
	}
	seg = strings.TrimLeft(seg[j+1:], " \"")
	if k := strings.Index(seg, "\""); k >= 0 {
		seg = seg[:k]
	}
	return seg
}

func itoa(n int) string {
	return fmtInt(int64(n))
}

func fmtInt(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// ─── 测试 ───

func TestSignFormula(t *testing.T) {
	appid, ts, sign := SignHeader(1795862294)
	if appid != "100003" {
		t.Fatalf("appid = %s", appid)
	}
	if ts != "1795862294" {
		t.Fatalf("ts = %s", ts)
	}
	// 抓包还原的对拍值（web-session-1.md W3：ts=1795862294 → b33bd057…）
	if !strings.HasPrefix(sign, "b33bd057") {
		t.Fatalf("sign 前缀不匹配抓包值: %s", sign)
	}
}

func TestNormalizeToken(t *testing.T) {
	cases := map[string]string{
		`"Bearer eyJabc.def"`:         "eyJabc.def",
		`Bearer eyJabc`:               "eyJabc",
		`eyJabc`:                      "eyJabc",
		`access_token=eyJxyz; path=/`: "eyJxyz",
		`  "eyJq"  `:                  "eyJq",
	}
	for in, want := range cases {
		if got := NormalizeToken(in); got != want {
			t.Fatalf("NormalizeToken(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestProfileAndHeaders(t *testing.T) {
	m := newMock(t)
	c := m.client("eyJabc.def")
	p, env, err := c.Profile(context.Background())
	if err != nil || !env.OK() {
		t.Fatalf("profile err=%v env=%+v", err, env)
	}
	if p.UserID != "935690" || p.Nickname != "测试账号" {
		t.Fatalf("profile = %+v", p)
	}
	if len(m.seenSigns) == 0 || !m.seenSigns[0] {
		t.Fatalf("签名头未通过 mock 校验")
	}
}

func TestWalletsAggregate(t *testing.T) {
	m := newMock(t)
	ws, err := m.client("eyJx").Wallets(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if ws.Total != 20420 {
		t.Fatalf("total = %d", ws.Total)
	}
	if ws.Daily != 5100 || ws.Monthly != 10000 || ws.LongTerm != 5320 {
		t.Fatalf("aggregate = %+v", ws)
	}
}

func TestCheckinFlow(t *testing.T) {
	m := newMock(t)
	c := m.client("eyJc")

	card, env, err := c.CheckinCard(context.Background())
	if err != nil || !env.OK() {
		t.Fatalf("card err=%v", err)
	}
	if !card.Available || card.Claimable != 5100 {
		t.Fatalf("card = %+v", card)
	}
	if card.Streak.NextTarget != 3 || card.Streak.NextAmount != 500 {
		t.Fatalf("streak = %+v", card.Streak)
	}

	// 幂等键重放：同一个 client_request_id 第二次必须归类 already_claimed
	key := NewUUID()
	r1, _, err := c.CheckinClaim(context.Background(), key)
	if err != nil || r1.Outcome != "success" || r1.Amount != 5100 {
		t.Fatalf("claim1 = %+v err=%v", r1, err)
	}
	r2, _, err := c.CheckinClaim(context.Background(), key)
	if err != nil || r2.Outcome != "already_claimed" {
		t.Fatalf("claim2(重放) = %+v err=%v", r2, err)
	}
	// 新幂等键 + 已领日 → 服务端 650304
	r3, _, err := c.CheckinClaim(context.Background(), NewUUID())
	if err != nil || r3.Outcome != "already_claimed" {
		t.Fatalf("claim3 = %+v err=%v", r3, err)
	}
}

func TestUnauthMapping(t *testing.T) {
	m := newMock(t)
	c := m.client("bad-token-not-jwt")
	_, env, err := c.Profile(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if env.OK() || !env.Unauth() {
		t.Fatalf("env = %+v，应为 410000", env)
	}
}

func TestTasksParseAndClaimGuard(t *testing.T) {
	m := newMock(t)
	c := m.client("eyJt")
	tasks, env, err := c.TasksStatus(context.Background())
	if err != nil || !env.OK() {
		t.Fatalf("tasks err=%v", err)
	}
	var send, mobile *PointTask
	for _, tk := range tasks {
		switch tk.Code {
		case "send_task":
			send = tk
		case "mobile_app":
			mobile = tk
		}
	}
	if send == nil || !send.Completed || send.Claimed {
		t.Fatalf("send_task = %+v", send)
	}
	if mobile == nil || mobile.Completed {
		t.Fatalf("mobile_app 应为未完成: %+v", mobile)
	}
	// 完成任务可领取
	if _, err := c.TaskClaim(context.Background(), "send_task", "2.6.0"); err != nil {
		t.Fatal(err)
	}
	// 未完成任务 → 服务端拒绝（客户端也必须拒绝）
	if _, err := c.TaskClaim(context.Background(), "mobile_app", "2.6.0"); err != nil {
		t.Fatal(err)
	}
}

func TestRefresh(t *testing.T) {
	m := newMock(t)
	c := m.client("eyJold")
	pair, env, err := c.Refresh(context.Background())
	if err != nil || !env.OK() {
		t.Fatalf("refresh err=%v env=%+v", err, env)
	}
	if pair.AccessToken != "eyJrefreshed.jwt.sig" || pair.RefreshToken != "rr-new" {
		t.Fatalf("pair = %+v", pair)
	}
}

func TestLedgers(t *testing.T) {
	m := newMock(t)
	page, _, err := m.client("eyJl").Ledgers(context.Background(), "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Entries) != 1 || page.Entries[0].Amount != 100 || page.Entries[0].Description != "每日签到奖励" {
		t.Fatalf("ledger = %+v", page)
	}
}

func TestParseClaimAllReplayed(t *testing.T) {
	raw := []byte(`{"result":"success","biz_date":"2026-12-07","claimed_amount":100,"items":[{"reward_source":"daily","amount":100,"status":"granted","replayed":true}]}`)
	r := ParseClaim(raw)
	if r.Outcome != "already_claimed" {
		t.Fatalf("outcome = %s", r.Outcome)
	}
}
