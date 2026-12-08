// Package browserlogin 实现「点开浏览器登录 → 自动监控返回数据 → 拿到 token」闭环。
//
// 流程（用户点一次按钮，其余全自动）：
//
//  1. 基线扫描：记录当前浏览器 localStorage 里已存在的 AutoClaw token 集合
//     （含账号库已有账号），这些一律不算"新登录"。
//  2. 用系统默认浏览器打开 https://autoglm.zhipuai.cn/ 登录页。
//  3. 每 pollInterval（默认 3s）增量扫描 localStorage：
//     出现基线之外的新 token → 立即验证（user-profile）→ 入库 → 回调 captured。
//     Chrome 运行时文件锁按 localscan 的复制策略绕开；扫描失败静默重试下一轮。
//  4. 超时（默认 4 分钟）或用户取消 → 回调 timeout/canceled。
//
// 官方支持的另一条口子也在这里提供：OpenWebWithToken 用 ?autoglm_token= 注入
// （网页端 checkToken() 会把它写进 localStorage），用于"把账号切到浏览器"。
package browserlogin

import (
	"context"
	"os/exec"
	"runtime"
	"sync"
	"time"

	"clawdaddy/internal/localscan"
)

// WebLoginURL AutoClaw 网页端入口。
const WebLoginURL = "https://autoglm.zhipuai.cn/"

// Collector 浏览器扫描抽象（测试可注入）。
type Collector interface {
	Collect(onlyBrowserIDs []string) ([]localscan.Hit, *localscan.ScanReport)
}

// Verifier 验证并入库抽象（core.Service 实现；测试可注入）。
// 返回账号显示名；token 无效应返回 error。
type Verifier interface {
	VerifyAndStore(ctx context.Context, token, refreshToken, deviceID, source string) (string, error)
}

// Event 会话事件（stage: started/polling/captured/timeout/canceled/error）。
type Event struct {
	Stage   string `json:"stage"`
	Message string `json:"message"`
	Name    string `json:"name,omitempty"` // captured 时：账号显示名（不含 token）
	Detail  string `json:"detail,omitempty"`
}

// Session 一次浏览器登录捕获会话。
type Session struct {
	collector Collector
	verifier  Verifier
	onEvent   func(Event)

	interval time.Duration
	timeout  time.Duration

	mu       sync.Mutex
	cancel   bool
	done     bool
	lastNote string
}

// Start 启动会话：基线 → 开浏览器 → 轮询 → 捕获。
// 同一时间只允许一个会话（由调用方 core.Service 的互斥保证；这里再加一层防御）。
var activeSessionMu sync.Mutex
var activeSession *Session

func Start(collector Collector, verifier Verifier, onEvent func(Event)) (*Session, error) {
	activeSessionMu.Lock()
	defer activeSessionMu.Unlock()
	if activeSession != nil && !activeSession.isDone() {
		return nil, ErrAlreadyRunning
	}
	s := &Session{
		collector: collector,
		verifier:  verifier,
		onEvent:   onEvent,
		interval:  3 * time.Second,
		timeout:   4 * time.Minute,
	}
	activeSession = s
	go s.run()
	return s, nil
}

// Cancel 取消当前会话。
func Cancel() {
	activeSessionMu.Lock()
	defer activeSessionMu.Unlock()
	if activeSession != nil {
		activeSession.cancelSession()
	}
}

// Running 当前是否有会话在跑。
func Running() bool {
	activeSessionMu.Lock()
	defer activeSessionMu.Unlock()
	return activeSession != nil && !activeSession.isDone()
}

// ErrAlreadyRunning 已有会话在运行。
var ErrAlreadyRunning = errAlreadyRunning{}

type errAlreadyRunning struct{}

func (errAlreadyRunning) Error() string { return "已有浏览器登录会话在进行中" }

func (s *Session) isDone() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.done
}

func (s *Session) cancelSession() {
	s.mu.Lock()
	s.cancel = true
	s.mu.Unlock()
}

func (s *Session) emit(e Event) {
	if s.onEvent != nil {
		s.onEvent(e)
	}
	s.mu.Lock()
	s.lastNote = e.Stage + ":" + e.Message
	s.mu.Unlock()
}

// run 主循环。
func (s *Session) run() {
	defer func() {
		activeSessionMu.Lock()
		if activeSession == s {
			activeSession = nil
		}
		activeSessionMu.Unlock()
		s.mu.Lock()
		s.done = true
		s.mu.Unlock()
	}()

	ctx := context.Background()

	// 1. 基线扫描
	known := map[string]bool{}
	hits, _ := s.collector.Collect(nil)
	for _, h := range hits {
		if h.Token != "" {
			known[h.Token] = true
		}
	}
	s.emit(Event{Stage: "started", Message: "基线扫描完成，正在打开浏览器登录页…"})

	// 2. 打开浏览器
	if err := openBrowserFn(WebLoginURL); err != nil {
		s.emit(Event{Stage: "error", Message: "无法打开浏览器：" + err.Error() + "（请手动打开 " + WebLoginURL + " 并登录）"})
	} else {
		s.emit(Event{Stage: "polling", Message: "请在浏览器中登录 AutoClaw（登录成功后自动捕获，最长等待 4 分钟）"})
	}

	deadline := time.Now().Add(s.timeout)
	for {
		s.mu.Lock()
		canceled := s.cancel
		s.mu.Unlock()
		if canceled {
			s.emit(Event{Stage: "canceled", Message: "已取消浏览器登录监控"})
			return
		}
		if time.Now().After(deadline) {
			s.emit(Event{Stage: "timeout", Message: "等待登录超时：未检测到新的 AutoClaw 登录态（请确认已在浏览器完成登录）"})
			return
		}
		time.Sleep(s.interval)

		// 3. 增量扫描
		hits, _ := s.collector.Collect(nil)
		for _, h := range hits {
			if h.Token == "" || known[h.Token] {
				continue
			}
			known[h.Token] = true
			name, err := s.verifier.VerifyAndStore(ctx, h.Token, h.RefreshToken, h.DeviceID, "browser")
			if err != nil {
				// 验证失败：可能是残页/过期值，继续等下一个（不结束会话）
				continue
			}
			s.emit(Event{Stage: "captured", Message: "已捕获浏览器登录态并验证入库", Name: name, Detail: h.Browser + " · " + h.Profile})
			return
		}
	}
}

// ─── 浏览器打开 ───

// OpenBrowser 用系统默认浏览器打开 URL（不阻塞、不弹黑框）。测试经 openBrowserFn 替换。
func OpenBrowser(url string) error {
	switch runtime.GOOS {
	case "windows":
		// rundll32 不会闪控制台窗口；失败再退 cmd start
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

// openBrowserFn 抽取出来便于测试替换（真实实现 = OpenBrowser）。
var openBrowserFn = OpenBrowser
