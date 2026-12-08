package store

import (
	"encoding/json"
	"os"
	"sync"
	"time"
)

// ─── 数据模型 ───

// Provider 常量（15 条产品线：AutoClaw + CreditDaddy 全量移植线；
// ZCode 已按用户决定整条移除，见施工单 §13 —— 用户有独立 zcode-switch）。
const (
	ProviderAutoClaw      = "autoclaw"
	ProviderWorkBuddy     = "workbuddy"
	ProviderWorkBuddyIntl = "workbuddy-intl"
	ProviderMiniMax       = "minimax"
	ProviderTrae          = "trae"
	ProviderDoubao        = "doubao"
	ProviderQoder         = "qoder"
	ProviderQoderCN       = "qoder-cn"
	ProviderMirasim       = "mirasim"
	ProviderCatpaw        = "catpaw"
	ProviderTokenHarbor   = "tokenharbor"
	ProviderXiaomiMimo    = "xiaomi-mimo"
	ProviderRiver         = "river"
	ProviderModelScope    = "modelscope"
	ProviderLongCat       = "longcat"
	ProviderLoomy         = "loomy"
)

// ProviderLabel 产品线显示名。
func ProviderLabel(p string) string {
	switch p {
	case "", ProviderAutoClaw:
		return "AutoClaw"
	case ProviderWorkBuddy:
		return "WorkBuddy"
	case ProviderWorkBuddyIntl:
		return "WorkBuddy 国际版"
	case ProviderMiniMax:
		return "MiniMax"
	case ProviderTrae:
		return "Trae"
	case ProviderDoubao:
		return "豆包"
	case ProviderQoder:
		return "Qoder 国际版"
	case ProviderQoderCN:
		return "Qoder 国内版"
	case ProviderMirasim:
		return "Mirasim"
	case ProviderCatpaw:
		return "妙手 CatPaw"
	case ProviderTokenHarbor:
		return "Token Harbor"
	case ProviderXiaomiMimo:
		return "小米 MiMo"
	case ProviderRiver:
		return "River AI"
	case ProviderModelScope:
		return "ModelScope 魔搭"
	case ProviderLongCat:
		return "LongCat"
	case ProviderLoomy:
		return "讯飞 Loomy"
	}
	return p
}

// ProviderGroup 产品线聚合视图（UI 点入分类用）：组 key → 展示名 → 成员线。
var ProviderGroups = []struct {
	Key     string
	Label   string
	Members []string
}{
	{"autoclaw", "AutoClaw", []string{ProviderAutoClaw}},
	{"workbuddy", "WorkBuddy", []string{ProviderWorkBuddy, ProviderWorkBuddyIntl}},
	{"minimax", "MiniMax", []string{ProviderMiniMax}},
	{"trae", "Trae", []string{ProviderTrae}},
	{"doubao", "豆包", []string{ProviderDoubao}},
	{"qoder", "Qoder", []string{ProviderQoder, ProviderQoderCN}},
	{"mirasim", "Mirasim", []string{ProviderMirasim}},
	{"catpaw", "妙手", []string{ProviderCatpaw}},
	{"loomy", "讯飞 Loomy", []string{ProviderLoomy}},
	{"modelscope", "ModelScope", []string{ProviderModelScope}},
	{"longcat", "LongCat", []string{ProviderLongCat}},
	{"doubao-misc", "其他平台", []string{ProviderXiaomiMimo, ProviderRiver, ProviderTokenHarbor}},
}

// ProvidersAll 全部 15 条线。
func ProvidersAll() []string {
	return []string{ProviderAutoClaw, ProviderWorkBuddy, ProviderWorkBuddyIntl, ProviderMiniMax,
		ProviderTrae, ProviderDoubao, ProviderQoder, ProviderQoderCN, ProviderMirasim,
		ProviderCatpaw, ProviderTokenHarbor, ProviderXiaomiMimo, ProviderRiver, ProviderModelScope,
		ProviderLongCat, ProviderLoomy}
}

// Account 一个产品线账号（AutoClaw / WorkBuddy / MiniMax / Trae / 豆包）。
// 敏感字段（Token/RefreshToken/Cookie）为加密串；Meta 只存非敏感辅助信息。
type Account struct {
	ID           string         `json:"id"`
	Name         string         `json:"name"`
	Provider     string         `json:"provider,omitempty"`      // 空 = autoclaw（兼容旧数据）
	Token        string         `json:"token"`                   // 加密存储
	RefreshToken string         `json:"refresh_token,omitempty"` // 加密存储
	Cookie       string         `json:"cookie,omitempty"`        // 加密存储（豆包会话线）
	UID          string         `json:"uid,omitempty"`
	Phone        string         `json:"phone,omitempty"` // 掩码
	Nickname     string         `json:"nickname,omitempty"`
	Email        string         `json:"email,omitempty"`
	Host         string         `json:"host,omitempty"`      // 探测出的主 host
	Accel        string         `json:"accel,omitempty"`     // 桌面端加速 host（签到兜底；测试指向 mock）
	DeviceID     string         `json:"device_id,omitempty"` // 每账号独立设备号（对齐桌面端 device_identity）
	Region       string         `json:"region,omitempty"`    // cn / intl（JWT source_id 判定）
	Source       string         `json:"source"`              // manual / browser / local-import / sms-login / import / cookie-paste
	Enabled      bool           `json:"enabled"`
	CreatedAt    string         `json:"created_at"`
	Note         string         `json:"note,omitempty"`
	ExpiresAt    string         `json:"expires_at,omitempty"` // token 到期（ISO）
	Meta         map[string]any `json:"meta,omitempty"`       // 非敏感辅助信息（domain/enterpriseId/session 模板/deviceId…）

	// 运行状态（冗余存进账号记录，UI 一次读全）
	LastCheckin      string      `json:"last_checkin,omitempty"` // ISO 时间
	LastCheckinDay   string      `json:"last_checkin_day,omitempty"`
	LastResult       *Result     `json:"last_result,omitempty"`
	Balance          *WalletSet  `json:"balance,omitempty"`
	BalanceFetchedAt string      `json:"balance_fetched_at,omitempty"`
	Tasks            []*TaskView `json:"tasks,omitempty"`
	TasksFetchedAt   string      `json:"tasks_fetched_at,omitempty"`
}

// Provider 兼容旧数据（空 = autoclaw）。
func (a Account) ProviderID() string {
	if a.Provider == "" {
		return ProviderAutoClaw
	}
	return a.Provider
}

// IsAutoClaw 是否 AutoClaw 线。
func (a Account) IsAutoClaw() bool { return a.ProviderID() == ProviderAutoClaw }

// HasCheckin 是否支持每日签到/领取（无签到线：mirasim/catpaw/cookie 线按套餐或登录发放）。
func (a Account) HasCheckin() bool {
	switch a.ProviderID() {
	case ProviderAutoClaw, ProviderWorkBuddy, ProviderWorkBuddyIntl, ProviderMiniMax,
		ProviderTrae, ProviderDoubao, ProviderQoder, ProviderQoderCN:
		return true
	}
	return false
}

// IsCookieLine 凭据为浏览器会话 Cookie 的产品线（豆包同口径）。
func (a Account) IsCookieLine() bool {
	switch a.ProviderID() {
	case ProviderDoubao, ProviderModelScope, ProviderLongCat, ProviderXiaomiMimo, ProviderTokenHarbor:
		return true
	}
	return false
}

// Result 签到/领取结果。
type Result struct {
	Status  string `json:"status"` // ok / already / failed / skipped / no_card / token_expired
	Message string `json:"message"`
	Amount  int64  `json:"amount"`
	At      string `json:"at"`
}

// TaskView UI 展示用任务快照。
type TaskView struct {
	Code        string `json:"code"`
	Description string `json:"description"`
	Reward      int64  `json:"reward"`
	Completed   bool   `json:"completed"`
	Claimed     bool   `json:"claimed"`
	Progress    string `json:"progress,omitempty"`
}

// WalletSet 钱包聚合视图（存储层持有一份，避免 import api 造成环）。
// AutoClaw 线用 Total/Daily/Monthly/...；其他产品线用 Remaining/Parts/Plan。
type WalletSet struct {
	Total    int64            `json:"total"`
	Daily    int64            `json:"daily"`
	Monthly  int64            `json:"monthly"`
	LongTerm int64            `json:"long_term"`
	Campaign int64            `json:"campaign"`
	Expiring int64            `json:"expiring"`
	ExpireAt string           `json:"expire_at,omitempty"`
	Wallets  []map[string]any `json:"wallets,omitempty"` // 原始钱包列表（弹窗展示）
	Source   string           `json:"source,omitempty"`
	// 多产品线通用字段（workbuddy / minimax / trae / doubao）
	Remaining float64          `json:"remaining,omitempty"`
	Used      float64          `json:"used,omitempty"`
	Unit      string           `json:"unit,omitempty"` // 积分 / 额度（空 = 积分）
	Plan      string           `json:"plan,omitempty"`
	PlanExpAt string           `json:"plan_expires_at,omitempty"`
	Parts     []map[string]any `json:"parts,omitempty"` // {name,total,used,remaining,expires_at,recurring}
}

// Settings 应用设置。
type Settings struct {
	AutoCheckin    bool   `json:"auto_checkin"`             // 自动签到总开关
	Mode           string `json:"mode"`                     // daily / interval
	DailyAt        string `json:"daily_at"`                 // HH:MM（UTC+8）
	JitterMinutes  int    `json:"jitter_minutes"`           // 0-59 随机延迟
	IntervalMin    int    `json:"interval_min"`             // interval 模式间隔（>=15）
	AutoRetry      int    `json:"auto_retry"`               // 失败重试次数（0-5）
	AutoRefreshBal bool   `json:"auto_refresh_balance"`     // 领取后自动刷新余额
	AutoTaskClaim  bool   `json:"auto_task_claim"`          // 自动领取已完成任务（仅 completed，安全口径）
	ActiveID       string `json:"active_id,omitempty"`      // 当前活动账号
	OpenWebBase    string `json:"open_web_base"`            // 网页版 base URL
	RunAtLogin     bool   `json:"run_at_login"`             // 开机自启（Windows 注册表）
	HostOverride   string `json:"host_override,omitempty"`  // 主 host 覆盖
	CheckinWindow  string `json:"checkin_window,omitempty"` // 保留字段
	WbClientPath   string `json:"wb_client_path,omitempty"` // WorkBuddy 客户端 exe 自定义路径（加密会话密钥提取用）
}

func DefaultSettings() *Settings {
	return &Settings{
		AutoCheckin:    true,
		Mode:           "daily",
		DailyAt:        "00:07",
		JitterMinutes:  20,
		IntervalMin:    120,
		AutoRetry:      2,
		AutoRefreshBal: true,
		AutoTaskClaim:  false,
		OpenWebBase:    "https://autoglm.zhipuai.cn/",
	}
}

// State 全局运行状态。
type State struct {
	LastTick     string            `json:"last_tick,omitempty"`     // 上轮签到时间
	NextTickAt   string            `json:"next_tick_at,omitempty"`  // 下轮计划时间（ISO）
	Ticking      bool              `json:"ticking"`                 // 轮询进行中（易失，不持久化也行）
	ClaimsByDay  map[string]string `json:"claims_by_day,omitempty"` // accountID -> biz_date（签到去重日历）
	TotalClaimed int64             `json:"total_claimed"`           // 累计领取积分
	StartedAt    string            `json:"started_at,omitempty"`
}

// ─── Store ───

// Store 带串行队列的 JSON 存储引擎（读-改-写全部串行，避免并发覆盖）。
type Store struct {
	mu sync.Mutex

	accounts *[]Account
	state    *State
	settings *Settings

	box SecretBox
}

// Open 打开存储并加载全部文件。
func Open(box SecretBox) (*Store, error) {
	if err := EnsureDir(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(Paths()["log"], 0o700); err != nil {
		return nil, err
	}
	s := &Store{box: box}
	accounts := []Account{}
	if err := readJSON(Paths()["accounts"], &accounts, &accounts); err != nil {
		return nil, err
	}
	s.accounts = &accounts

	state := &State{}
	if err := readJSON(Paths()["state"], state, state); err != nil {
		return nil, err
	}
	if state.ClaimsByDay == nil {
		state.ClaimsByDay = map[string]string{}
	}
	s.state = state

	settings := DefaultSettings()
	if err := readJSON(Paths()["settings"], settings, settings); err != nil {
		return nil, err
	}
	s.settings = settings
	return s, nil
}

// Box 返回加密器。
func (s *Store) Box() SecretBox { return s.box }

// ─── 账号访问（串行） ───

// WithAccounts 串行地读 → 改 → 存账号列表。fn 直接修改传入切片，返回值作为新列表（nil 表示沿用原切片）。
func (s *Store) WithAccounts(fn func(list []Account) []Account) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := fn(*s.accounts)
	if out != nil {
		*s.accounts = out
	}
	return s.saveAccountsLocked()
}

// GetAccounts 返回账号快照（已按创建时间排序）。
func (s *Store) GetAccounts() []Account {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Account, len(*s.accounts))
	copy(out, *s.accounts)
	return out
}

// FindAccount 按 ID 查找（快照拷贝）。
func (s *Store) FindAccount(id string) (Account, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range *s.accounts {
		if a.ID == id {
			return a, true
		}
	}
	return Account{}, false
}

func (s *Store) saveAccountsLocked() error {
	backupFile(Paths()["accounts"])
	data, err := json.MarshalIndent(*s.accounts, "", "  ")
	if err != nil {
		return err
	}
	return AtomicWrite(Paths()["accounts"], data)
}

// ─── 设置 ───

// WithSettings 串行读 → 改 → 存设置。
func (s *Store) WithSettings(fn func(cfg *Settings)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(s.settings)
	data, err := json.MarshalIndent(s.settings, "", "  ")
	if err != nil {
		return err
	}
	return AtomicWrite(Paths()["settings"], data)
}

// GetSettings 返回设置快照。
func (s *Store) GetSettings() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return *s.settings
}

// ─── 状态 ───

// WithState 串行读 → 改 → 存状态。
func (s *Store) WithState(fn func(st *State)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(s.state)
	data, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return err
	}
	return AtomicWrite(Paths()["state"], data)
}

// GetState 返回状态快照。
func (s *Store) GetState() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return *s.state
}

// ─── 便捷操作 ───

// PutAccount 新增或更新账号（按 ID 匹配）。
func (s *Store) PutAccount(a Account) error {
	return s.WithAccounts(func(list []Account) []Account {
		for i := range list {
			if list[i].ID == a.ID {
				list[i] = a
				return list
			}
		}
		return append(list, a)
	})
}

// DeleteAccount 删除账号。
func (s *Store) DeleteAccount(id string) bool {
	found := false
	_ = s.WithAccounts(func(list []Account) []Account {
		out := list[:0]
		for _, a := range list {
			if a.ID == id {
				found = true
				continue
			}
			out = append(out, a)
		}
		return out
	})
	return found
}

// MarkClaimed 记录账号当日已领取（biz_date 口径）。
func (s *Store) MarkClaimed(accountID, day string, amount int64) {
	_ = s.WithState(func(st *State) {
		if st.ClaimsByDay == nil {
			st.ClaimsByDay = map[string]string{}
		}
		st.ClaimsByDay[accountID] = day
		st.TotalClaimed += amount
	})
}

// ClaimedDay 账号最近一次领取的业务日。
func (s *Store) ClaimedDay(accountID string) string {
	st := s.GetState()
	if st.ClaimsByDay == nil {
		return ""
	}
	return st.ClaimsByDay[accountID]
}

// Today 判断某天是否是“今天”（UTC+8 口径）。
func Today(day string) bool {
	return day != "" && day == DayKey(time.Now())
}

// FindAccountByUID 按 UID 查找账号（快照拷贝）。
func (s *Store) FindAccountByUID(uid string) (Account, bool) {
	if uid == "" {
		return Account{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range *s.accounts {
		if a.UID == uid {
			return a, true
		}
	}
	return Account{}, false
}

// FindAccountByProviderUID 按 产品线+UID 查找（跨产品线 uid 可能撞号，必须带 provider）。
func (s *Store) FindAccountByProviderUID(provider, uid string) (Account, bool) {
	if uid == "" {
		return Account{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range *s.accounts {
		if a.UID == uid && a.ProviderID() == provider {
			return a, true
		}
	}
	return Account{}, false
}
