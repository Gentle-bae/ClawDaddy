// Package core 组合 store + api，实现账号服务、签到流程与自动调度。
package core

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"clawdaddy/internal/api"
	"clawdaddy/internal/store"
)

const ClientVersion = "1.0.0"

// Logger 日志回调（level: info/warn/error）。
type Logger func(level, tag, msg string)

// Emitter UI 事件回调（event: accounts/log/tick/settings）。
type Emitter func(event string, payload any)

// Service 业务服务。
type Service struct {
	Store *store.Store
	Log   Logger
	Emit  Emitter

	mu      sync.Mutex
	queue   chan func() // 串行工作队列（所有账号网络操作）
	stopped chan struct{}
	Now     func() time.Time // 可注入时钟（测试）

	// 活动任务上下文（Close 时统一取消，避免 goroutine 堆积）
	ctxCancelsMu sync.Mutex
	ctxCancels   []context.CancelFunc

	// OnResync 设置变更后的调度重排钩子（main 注入 scheduler.Resync）
	OnResync func()

	// LoginLauncher 内嵌登录窗口启动器（main 注入；仅 Windows WebView2 环境）
	LoginLauncher EmbeddedLoginLauncher

	// 同账号重复日志熔断（实测 BUG-J：同一「凭据作废」日志 2 秒内重复 4 次）
	logMu   sync.Mutex
	logSeen map[string]time.Time
}

// New 构造服务并启动串行队列。
func New(st *store.Store, log Logger, emit Emitter) *Service {
	if log == nil {
		log = func(string, string, string) {}
	}
	if emit == nil {
		emit = func(string, any) {}
	}
	s := &Service{
		Store:   st,
		Log:     log,
		Emit:    emit,
		queue:   make(chan func(), 256),
		stopped: make(chan struct{}),
		Now:     time.Now,
		logSeen: map[string]time.Time{},
	}
	go s.worker()
	return s
}

func (s *Service) worker() {
	for {
		select {
		case fn := <-s.queue:
			func() {
				defer func() {
					if r := recover(); r != nil {
						s.Log("error", "CORE", fmt.Sprintf("工作队列 panic: %v", r))
					}
				}()
				fn()
			}()
		case <-s.stopped:
			return
		}
	}
}

// Submit 提交后台任务（异步、串行）。
func (s *Service) Submit(fn func()) {
	select {
	case s.queue <- fn:
	default:
		s.Log("warn", "CORE", "工作队列已满，任务被丢弃")
	}
}

// SubmitSync 提交并等待完成（带结果回调在 fn 内自行 emit）。
func (s *Service) SubmitSync(fn func()) {
	done := make(chan struct{})
	s.Submit(func() {
		fn()
		close(done)
	})
	select {
	case <-done:
	case <-time.After(120 * time.Second):
		s.Log("warn", "CORE", "同步任务超时")
	}
}

// Close 停止服务（取消全部活动任务上下文）。
func (s *Service) Close() {
	select {
	case <-s.stopped:
	default:
		close(s.stopped)
	}
	s.ctxCancelsMu.Lock()
	for _, cancel := range s.ctxCancels {
		cancel()
	}
	s.ctxCancels = nil
	s.ctxCancelsMu.Unlock()
}

// ─── Client 构建 ───

// clientFor 用账号记录构建 API 客户端（解密 token）。
func (s *Service) clientFor(a store.Account) (*api.Client, string, error) {
	token, err := store.OpenText(s.Store.Box(), a.Token)
	if err != nil {
		return nil, a.ID, err
	}
	refresh, _ := store.OpenText(s.Store.Box(), a.RefreshToken)
	host := a.Host
	if cfg := s.Store.GetSettings(); cfg.HostOverride != "" {
		host = cfg.HostOverride
	}
	if host == "" {
		host = api.HostCNPrimary
	}
	accel := a.Accel
	if accel == "" {
		accel = api.HostCNAccel
	}
	if host == accel {
		accel = host // 测试/自定义网关：两 host 同源
	}
	c := api.NewClient(token, refresh, a.DeviceID, host, accel)
	return c, token, nil
}

// ─── 账号管理 ───

// AddAccountInput 添加账号入参。
type AddAccountInput struct {
	Token        string `json:"token"`
	RefreshToken string `json:"refresh_token"`
	Name         string `json:"name"`
	Note         string `json:"note"`
}

// AddAccountResult 添加结果（探测到的身份与余额）。
type AddAccountResult struct {
	Account store.Account `json:"account"`
	Profile *api.Profile  `json:"profile"`
}

// AddAccount 探测 → 入库。host 自动检测；身份来自 user-profile。
func (s *Service) AddAccount(ctx context.Context, in AddAccountInput) (*AddAccountResult, error) {
	return s.addAccountWithAccel(ctx, in, "", "")
}

// addAccountWithAccel host/accel 非空时跳过自动探测（测试/高级用法）。
func (s *Service) addAccountWithAccel(ctx context.Context, in AddAccountInput, host, accel string) (*AddAccountResult, error) {
	tok := api.NormalizeToken(in.Token)
	if tok == "" {
		return nil, fmt.Errorf("token 不能为空")
	}
	refresh := api.NormalizeToken(in.RefreshToken)
	deviceID := api.NewUUID()

	if host == "" {
		h, _, err := api.DetectHost(ctx, tok, deviceID, hostCandidates(s.Store)...)
		if err != nil {
			return nil, err
		}
		host = h
	}
	if accel == "" {
		accel = api.HostCNAccel
	}
	if host == accel {
		accel = host
	}
	c := api.NewClient(tok, refresh, deviceID, host, accel)
	profile, env, err := c.Profile(ctx)
	if err != nil {
		return nil, fmt.Errorf("探测身份失败：%v", err)
	}
	if !env.OK() {
		return nil, fmt.Errorf("token 验证失败（code=%d %s）", env.Code, env.Msg)
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = defaultName(profile)
	}
	a := store.Account{
		ID:           api.NewUUID(),
		Name:         name,
		Token:        mustSeal(s, tok),
		RefreshToken: mustSeal(s, refresh),
		UID:          profile.UserID,
		Phone:        profile.Phone,
		Nickname:     profile.Nickname,
		Email:        profile.Email,
		Host:         host,
		Accel:        accel,
		DeviceID:     deviceID,
		Source:       "manual",
		Enabled:      true,
		CreatedAt:    store.NowISO(),
		Note:         in.Note,
	}
	// 顺带拉一次余额与任务
	s.hydrateAccount(ctx, &a, c)
	if err := s.Store.PutAccount(a); err != nil {
		return nil, err
	}
	s.Log("info", "ACCOUNT", fmt.Sprintf("账号已添加：%s（uid=%s host=%s）", name, profile.UserID, host))
	s.emitAccounts()
	return &AddAccountResult{Account: a, Profile: profile}, nil
}

func hostCandidates(st *store.Store) []string {
	var out []string
	if cfg := st.GetSettings(); cfg.HostOverride != "" {
		out = append(out, cfg.HostOverride)
	}
	return append(out, api.HostCNPrimary, api.HostCNAccel, api.HostIntl)
}

func defaultName(p *api.Profile) string {
	if p == nil {
		return ""
	}
	if p.Nickname != "" {
		return p.Nickname
	}
	if p.Phone != "" {
		return p.Phone
	}
	if p.UserID != "" {
		return "账号 " + p.UserID
	}
	return "新账号"
}

func mustSeal(s *Service, v string) string {
	sealed, err := store.SealText(s.Store.Box(), v)
	if err != nil {
		s.Log("error", "STORE", "加密失败："+err.Error())
		return ""
	}
	return sealed
}

// AccountView 对外（UI）展示视图：不含敏感字段。
type AccountView struct {
	store.Account
	TokenMasked  string `json:"token_masked"`
	HasRefresh   bool   `json:"has_refresh"`
	Active       bool   `json:"active"`
	ClaimedToday bool   `json:"claimed_today"`
	UIState      string `json:"ui_state"` // 有效状态（valid/needs_relogin/expired/disabled/rate_limited/network_error；UI 分组/统计同口径）
}

// ListAccounts 全部账号视图。
func (s *Service) ListAccounts() []AccountView {
	accs := s.Store.GetAccounts()
	active := s.Store.GetSettings().ActiveID
	now := store.DayKey(s.Now())
	out := make([]AccountView, 0, len(accs))
	for _, a := range accs {
		v := AccountView{Account: a}
		// 安全卫生：视图不携带凭据密文（存储不受影响）
		v.Token = ""
		v.RefreshToken = ""
		v.Cookie = ""
		if t, err := store.OpenText(s.Store.Box(), a.Token); err == nil {
			v.TokenMasked = store.MaskToken(t)
		}
		v.HasRefresh = a.RefreshToken != ""
		v.Active = a.ID == active
		v.ClaimedToday = a.LastCheckinDay == now && a.LastResult != nil &&
			(a.LastResult.Status == "ok" || a.LastResult.Status == "already")
		v.UIState = AccountEffectiveState(a)
		out = append(out, v)
	}
	return out
}

func (s *Service) emitAccounts() {
	s.Emit("accounts", s.ListAccounts())
}

// LogDedup 同 key 日志熔断（实测 BUG-J）：同一 key（账号+原因）在窗口期内只记一次，
// 不再让多路径触发的同一失败刷屏。窗口 90 秒。
func (s *Service) LogDedup(level, tag, key, msg string) {
	s.logMu.Lock()
	if s.logSeen == nil {
		s.logSeen = map[string]time.Time{}
	}
	if t, ok := s.logSeen[key]; ok && time.Since(t) < 90*time.Second {
		s.logMu.Unlock()
		return
	}
	s.logSeen[key] = time.Now()
	s.logMu.Unlock()
	s.Log(level, tag, msg)
}

// DeleteAccount 删除。
func (s *Service) DeleteAccount(id string) bool {
	ok := s.Store.DeleteAccount(id)
	if ok {
		_ = s.Store.WithSettings(func(cfg *store.Settings) {
			if cfg.ActiveID == id {
				cfg.ActiveID = ""
			}
		})
		s.Log("info", "ACCOUNT", "账号已删除："+id)
		s.emitAccounts()
	}
	return ok
}

// RenameAccount 重命名。
func (s *Service) RenameAccount(id, name string) error {
	err := s.Store.WithAccounts(func(list []store.Account) []store.Account {
		for i := range list {
			if list[i].ID == id {
				list[i].Name = strings.TrimSpace(name)
			}
		}
		return list
	})
	s.emitAccounts()
	return err
}

// SetActive 切换活动账号（“切换账号”主入口：签到/浏览/网页登录均以活动账号为默认）。
func (s *Service) SetActive(id string) error {
	err := s.Store.WithSettings(func(cfg *store.Settings) { cfg.ActiveID = id })
	if err == nil {
		a, _ := s.Store.FindAccount(id)
		s.Log("info", "ACCOUNT", "已切换活动账号："+a.Name)
	}
	s.emitAccounts()
	return err
}

// SetEnabled 启用/停用账号（停用后自动签到跳过）。
func (s *Service) SetEnabled(id string, enabled bool) error {
	err := s.Store.WithAccounts(func(list []store.Account) []store.Account {
		for i := range list {
			if list[i].ID == id {
				list[i].Enabled = enabled
				if enabled && list[i].LastResult != nil && IsFailureStatus(list[i].LastResult.Status) {
					// 手动启用失效账号：清除失效标记（用户显式决定重试）
					list[i].LastResult = &store.Result{Status: "renewed", Message: "手动启用（凭据有效性以最近验证为准）", At: store.NowISO()}
				}
			}
		}
		return list
	})
	s.emitAccounts()
	return err
}

// StartupSweep 启动清扫（实测 BUG-I）：凭据明确过期（ExpiresAt < now）但仍启用的账号
// 统一停用并标记 expired，不再让自动签到调度在必然失败的重试上空转。
// 只处理有明确到期时间的账号；ExpiresAt 为零值（未知）不动。配合 AccountEffectiveState，
// 即使清扫前 UI/调度也已按 expired 口径处理（双保险）。
func (s *Service) StartupSweep() {
	now := time.Now()
	changed := 0
	_ = s.Store.WithAccounts(func(list []store.Account) []store.Account {
		for i := range list {
			if !list[i].Enabled {
				continue
			}
			if t := parseISOTime(list[i].ExpiresAt); !t.IsZero() && t.Before(now) {
				list[i].Enabled = false
				list[i].LastResult = &store.Result{
					Status:  "expired",
					Message: "凭据已过期（到期时间已过），启动清扫时停用；请点「重新登录」或重新导入",
					At:      store.NowISO(),
				}
				changed++
			}
		}
		return list
	})
	if changed > 0 {
		s.Log("warn", "SWEEP", fmt.Sprintf("启动清扫：%d 个凭据已过期账号已停用（不参与自动签到，见「需重新登录」分组）", changed))
		s.emitAccounts()
	}
}
