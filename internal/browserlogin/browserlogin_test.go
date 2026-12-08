package browserlogin

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"clawdaddy/internal/localscan"
)

// ─── 测试桩 ───

type fakeCollector struct {
	mu    sync.Mutex
	snaps [][]localscan.Hit // 每次 Collect 依次返回
	calls int
}

func (f *fakeCollector) Collect([]string) ([]localscan.Hit, *localscan.ScanReport) {
	f.mu.Lock()
	defer f.mu.Unlock()
	idx := f.calls
	if idx >= len(f.snaps) {
		idx = len(f.snaps) - 1
	}
	if idx < 0 {
		idx = 0
	}
	f.calls++
	return f.snaps[idx], &localscan.ScanReport{}
}

func (f *fakeCollector) push(hits []localscan.Hit) {
	f.mu.Lock()
	f.snaps = append(f.snaps, hits)
	f.mu.Unlock()
}

type fakeVerifier struct {
	mu      sync.Mutex
	valid   map[string]string // token → name
	stored  []string
	callErr map[string]error
}

func (v *fakeVerifier) VerifyAndStore(_ context.Context, token, _, _, _ string) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err, ok := v.callErr[token]; ok {
		return "", err
	}
	if name, ok := v.valid[token]; ok {
		v.stored = append(v.stored, token)
		return name, nil
	}
	return "", errors.New("token 验证失败")
}

// speedSession 用 50ms 轮询、300ms 超时跑测试（不真实开浏览器——OpenBrowser 在
// 无图形环境 xdg-open 也会成功 spawn；测试里替换为 no-op 更稳）。

func newFastSession(c Collector, v Verifier, events *[]Event) *Session {
	s := &Session{collector: c, verifier: v, interval: 30 * time.Millisecond, timeout: 400 * time.Millisecond}
	s.onEvent = func(e Event) { *events = append(*events, e) }
	return s
}

func TestCaptureNewLogin(t *testing.T) {
	oldOpen := openBrowserFn
	openBrowserFn = func(string) error { return nil }
	defer func() { openBrowserFn = oldOpen }()

	tok := "eyJnew-a.eyJnew-b.new-c"
	col := &fakeCollector{}
	col.push([]localscan.Hit{}) // 基线：空
	ver := &fakeVerifier{valid: map[string]string{tok: "新账号"}}
	var events []Event
	s := newFastSession(col, ver, &events)
	activeSessionMu.Lock()
	activeSession = s
	activeSessionMu.Unlock()
	go s.run()

	// 200ms 后注入新 token（模拟用户登录成功）
	time.Sleep(150 * time.Millisecond)
	col.push([]localscan.Hit{{Token: tok, Browser: "Chrome", Profile: "Default"}})

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if s.isDone() {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !s.isDone() {
		t.Fatal("会话未结束")
	}
	ver.mu.Lock()
	defer ver.mu.Unlock()
	if len(ver.stored) != 1 || ver.stored[0] != tok {
		t.Fatalf("应入库 1 个新 token，got %v", ver.stored)
	}
	captured := false
	for _, e := range events {
		if e.Stage == "captured" && e.Name == "新账号" {
			captured = true
		}
	}
	if !captured {
		t.Fatalf("缺 captured 事件: %+v", events)
	}
}

func TestBaselineTokensNotCaptured(t *testing.T) {
	oldOpen := openBrowserFn
	openBrowserFn = func(string) error { return nil }
	defer func() { openBrowserFn = oldOpen }()

	tok := "eyJbase-a.eyJbase-b.base-c"
	col := &fakeCollector{}
	col.push([]localscan.Hit{{Token: tok}}) // 基线：已有该 token
	ver := &fakeVerifier{valid: map[string]string{tok: "旧账号"}}
	var events []Event
	s := newFastSession(col, ver, &events)
	s.interval = 20 * time.Millisecond
	s.timeout = 150 * time.Millisecond
	activeSessionMu.Lock()
	activeSession = s
	activeSessionMu.Unlock()
	s.run()
	ver.mu.Lock()
	defer ver.mu.Unlock()
	if len(ver.stored) != 0 {
		t.Fatal("基线 token 不应被重复入库")
	}
	timeoutSeen := false
	for _, e := range events {
		if e.Stage == "timeout" {
			timeoutSeen = true
		}
	}
	if !timeoutSeen {
		t.Fatalf("应超时结束: %+v", events)
	}
}

func TestInvalidTokenKeepsWaiting(t *testing.T) {
	oldOpen := openBrowserFn
	openBrowserFn = func(string) error { return nil }
	defer func() { openBrowserFn = oldOpen }()

	bad := "eyJbad-a.eyJbad-b.bad-c"
	good := "eyJgood-a.eyJgood-b.good-c"
	col := &fakeCollector{}
	col.push([]localscan.Hit{})
	ver := &fakeVerifier{
		valid:   map[string]string{good: "好号"},
		callErr: map[string]error{bad: errors.New("过期")},
	}
	var events []Event
	s := newFastSession(col, ver, &events)
	s.interval = 20 * time.Millisecond
	s.timeout = 500 * time.Millisecond
	activeSessionMu.Lock()
	activeSession = s
	activeSessionMu.Unlock()
	go s.run()

	time.Sleep(80 * time.Millisecond)
	col.push([]localscan.Hit{{Token: bad}})
	time.Sleep(60 * time.Millisecond)
	col.push([]localscan.Hit{{Token: good}})

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if s.isDone() {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	ver.mu.Lock()
	defer ver.mu.Unlock()
	if len(ver.stored) != 1 || ver.stored[0] != good {
		t.Fatalf("坏 token 应跳过、好 token 应入库: %v", ver.stored)
	}
}

func TestCancelStopsSession(t *testing.T) {
	oldOpen := openBrowserFn
	openBrowserFn = func(string) error { return nil }
	defer func() { openBrowserFn = oldOpen }()

	col := &fakeCollector{}
	col.push([]localscan.Hit{})
	ver := &fakeVerifier{valid: map[string]string{}}
	var events []Event
	s := newFastSession(col, ver, &events)
	s.interval = 30 * time.Millisecond
	s.timeout = 10 * time.Second
	activeSessionMu.Lock()
	activeSession = s
	activeSessionMu.Unlock()
	go s.run()
	time.Sleep(80 * time.Millisecond)
	s.cancelSession()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if s.isDone() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !s.isDone() {
		t.Fatal("取消后会话应结束")
	}
}

func TestOpenBrowserCommandExists(t *testing.T) {
	// 仅验证命令路径构造不 panic；在 CI 沙箱里 xdg-open 可能不存在，错误可接受
	_ = openBrowserFn("about:blank")
	_ = os.ErrNotExist
	_ = filepath.Separator
}
