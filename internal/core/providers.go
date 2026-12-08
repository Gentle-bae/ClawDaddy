package core

// ─── 多产品线分发（CreditDaddy providers.js 对齐） ───
//
// 账号按 Provider 分发签到 / 额度刷新 / 校验：
//   autoclaw        签到 asset-operation card/claim + task-complete 兜底；额度 wallets
//   workbuddy(-intl) 签到 billing daily-checkin；额度 get-user-resource；token 刷新轮换
//   minimax         签到 signin/claim；额度 membership；oauth2 刷新（单次轮换，立即落盘）
//   trae            签到 checkin_credits/claim；额度 ide_user_ent_usage；无 refresh
//   doubao          签到 campaign landing/checkin；额度 = 活动累计（cookie 会话线）
//
// 任务/流水/邀请码/短信/网页登录为 AutoClaw 线独占；其他线调用一律先拦。

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"clawdaddy/internal/doubao"
	"clawdaddy/internal/minimax"
	"clawdaddy/internal/store"
	"clawdaddy/internal/trae"
	"clawdaddy/internal/workbuddy"
)

// metaStr 取 Meta 字符串。
func metaStr(a store.Account, key string) string {
	if a.Meta == nil {
		return ""
	}
	if v, ok := a.Meta[key].(string); ok {
		return v
	}
	return ""
}

// wbAccount 组装 WorkBuddy 客户端参数。
func (s *Service) wbAccount(a store.Account) (*workbuddy.Account, error) {
	tok, err := store.OpenText(s.Store.Box(), a.Token)
	if err != nil || tok == "" {
		return nil, fmt.Errorf("读取本地凭据失败：%v", err)
	}
	ref, _ := store.OpenText(s.Store.Box(), a.RefreshToken)
	return &workbuddy.Account{
		ID:           a.ID,
		Token:        tok,
		RefreshToken: ref,
		UID:          a.UID,
		Provider:     a.ProviderID(),
		Domain:       metaStr(a, "domain"),
		EnterpriseID: metaStr(a, "enterpriseId"),
		ExpiresAt:    a.ExpiresAt,
	}, nil
}

// providerCheckin 按 provider 执行一轮签到（不含重试；重试在各 provider 内部）。
// 返回 (status, message, amount)。
func (s *Service) providerCheckin(ctx context.Context, a store.Account, force bool) (string, string, int64) {
	switch a.ProviderID() {
	case store.ProviderWorkBuddy, store.ProviderWorkBuddyIntl:
		return s.wbCheckin(ctx, a)
	case store.ProviderMiniMax:
		return s.mmCheckin(ctx, a)
	case store.ProviderTrae:
		return s.traeCheckin(ctx, a)
	case store.ProviderDoubao:
		return s.dbCheckin(ctx, a)
	case store.ProviderQoder, store.ProviderQoderCN:
		return s.qCheckin(ctx, a)
	default:
		return "", "", 0 // autoclaw 走 checkinOnce 主路径
	}
}

// ─── WorkBuddy ───

// wbRefreshIfNeeded WorkBuddy token 临期或 401 时刷新（返回新 client 参数；成功立即落盘）。
func (s *Service) wbRefreshIfNeeded(ctx context.Context, a *store.Account, wb *workbuddy.Account) bool {
	if wb.RefreshToken == "" {
		return false
	}
	if !workbuddy.IsExpired(a.ExpiresAt) {
		return false
	}
	return s.wbRefresh(ctx, a, wb)
}

func (s *Service) wbRefresh(ctx context.Context, a *store.Account, wb *workbuddy.Account) bool {
	creds, err := wb.Refresh(ctx)
	if err != nil {
		if errors.Is(err, workbuddy.ErrAuthInvalid) {
			// 同账号日志熔断（实测 BUG-J：签到+刷新+导入多路径同时触发，同一条作废日志 2 秒内重复 4 次）
			s.LogDedup("warn", "WB", "WB-DEAD|"+a.Name, fmt.Sprintf("[%s] WorkBuddy 凭据链已被服务端作废，标记需重新登录（不再参与自动签到）", a.Name))
			s.markNeedsRelogin(a.ID, "WorkBuddy 凭据链已被服务端作废（旧快照 refresh_token 已轮换），请在账号卡片点「重新登录」")
		} else {
			s.LogDedup("warn", "WB", "WB-REFRESH-FAIL|"+a.Name, fmt.Sprintf("[%s] WorkBuddy token 刷新失败：%v", a.Name, err))
		}
		return false
	}
	a.Token = mustSeal(s, creds.Token)
	a.RefreshToken = mustSeal(s, creds.RefreshToken)
	a.ExpiresAt = creds.ExpiresAt
	wb.Token = creds.Token
	wb.RefreshToken = creds.RefreshToken
	wb.ExpiresAt = creds.ExpiresAt
	s.persistTokens(a)
	s.Log("info", "WB", fmt.Sprintf("[%s] WorkBuddy token 已自动续期", a.Name))
	return true
}

// persistTokens 把可能刷新过的凭据写回账号库（串行队列内调用）。
func (s *Service) persistTokens(a *store.Account) {
	_ = s.Store.WithAccounts(func(list []store.Account) []store.Account {
		for i := range list {
			if list[i].ID == a.ID {
				list[i].Token = a.Token
				list[i].RefreshToken = a.RefreshToken
				list[i].Cookie = a.Cookie
				list[i].ExpiresAt = a.ExpiresAt
				list[i].DeviceID = a.DeviceID
			}
		}
		return list
	})
}

func (s *Service) wbCheckin(ctx context.Context, a store.Account) (string, string, int64) {
	wb, err := s.wbAccount(a)
	if err != nil {
		return "failed", err.Error(), 0
	}
	a2 := a
	s.wbRefreshIfNeeded(ctx, &a2, wb)
	res := wb.Checkin(ctx)
	if res.AuthDead {
		// 401 且有 refresh：刷新一次重试
		if wb.RefreshToken != "" && s.wbRefresh(ctx, &a2, wb) {
			res = wb.Checkin(ctx)
		}
	}
	status := map[string]string{"checked-in": "ok", "already": "already", "no-activity": "no_card", "failed": "failed", "token_expired": "token_expired"}[res.Status]
	if status == "" {
		status = "failed"
	}
	amount := int64(res.ClaimedAmount)
	switch status {
	case "ok":
		s.Store.MarkClaimed(a.ID, store.DayKey(s.Now()), amount)
		_ = s.Store.WithAccounts(func(list []store.Account) []store.Account {
			for i := range list {
				if list[i].ID == a.ID {
					list[i].ExpiresAt = a2.ExpiresAt
					if a2.Token != "" {
						list[i].Token = a2.Token
						list[i].RefreshToken = a2.RefreshToken
					}
				}
			}
			return list
		})
		s.refreshProviderBalance(a.ID)
	case "already":
		s.Store.MarkClaimed(a.ID, store.DayKey(s.Now()), 0)
	}
	return status, res.Message, amount
}

// ─── MiniMax ───

// mmWithAuth MiniMax 鉴权包装：过期先刷新（刷新前按本机 auth.json 对齐，防止链顶掉），
// 401 再刷新重试一次。凭据已被服务端作废时标记 needs_relogin 并停用（不无限刷新）。
func (s *Service) mmWithAuth(ctx context.Context, a *store.Account, fn func(token string) (string, string, int64)) (string, string, int64) {
	token, err := store.OpenText(s.Store.Box(), a.Token)
	if err != nil || token == "" {
		return "failed", "读取本地凭据失败", 0
	}
	refresh, _ := store.OpenText(s.Store.Box(), a.RefreshToken)
	if minimax.IsExpiredToken(a.ExpiresAt) && refresh != "" {
		before := a.LastResult
		if !s.mmRefresh(ctx, a) && a.LastResult != before && a.LastResult != nil && a.LastResult.Status == "needs_relogin" {
			// mmRefresh 已 markNeedsRelogin（写库+停用），本轮直接以 token_expired 终止
			return "token_expired", "MiniMax 凭据已被服务端作废（需重新登录，账号已停用待重登）", 0
		}
		token, _ = store.OpenText(s.Store.Box(), a.Token)
	}
	status, msg, amount := fn(token)
	if status == "token_expired" && refresh != "" {
		if s.mmRefresh(ctx, a) {
			token, _ = store.OpenText(s.Store.Box(), a.Token)
			status, msg, amount = fn(token)
		}
	}
	return status, msg, amount
}

// mmRefresh MiniMax 刷新：先按本机 auth.json 对齐（UID 归属校验），再走 oauth2/token。
// 刷新失败且服务端明确拒绝（invalid_grant/作废）→ 标 needs_relogin + 停用。
func (s *Service) mmRefresh(ctx context.Context, a *store.Account) bool {
	// 刷新前对齐：本机客户端可能已独立轮换链（spec §2.6 / CreditDaddy alignMiniMaxFromLocal）
	curRefresh, _ := store.OpenText(s.Store.Box(), a.RefreshToken)
	if al := minimax.AlignFromLocal(a.UID, curRefresh, metaStr(*a, "authRecordKey")); al.Changed && al.RefreshToken != "" {
		s.Log("info", "MM", fmt.Sprintf("[%s] 检测到本机客户端已轮换凭据，刷新前先对齐最新 refreshToken", a.Name))
		if al.AccessToken != "" {
			a.Token = mustSeal(s, al.AccessToken)
		}
		a.RefreshToken = mustSeal(s, al.RefreshToken)
		if al.ExpiresAt != "" {
			a.ExpiresAt = al.ExpiresAt
		}
		s.persistTokens(a)
	} else if al.Skipped != "" {
		s.Log("info", "MM", fmt.Sprintf("[%s] 刷新前对齐跳过：%s", a.Name, al.Skipped))
	}
	refresh, _ := store.OpenText(s.Store.Box(), a.RefreshToken)
	if refresh == "" {
		return false
	}
	creds, err := minimax.Refresh(ctx, refresh)
	if err != nil {
		s.LogDedup("warn", "MM", "MM-REFRESH-FAIL|"+a.Name, fmt.Sprintf("[%s] MiniMax token 自动刷新失败：%v", a.Name, err))
		if errors.Is(err, minimax.ErrRefreshAuth) || errors.Is(err, minimax.ErrAuth) {
			s.markNeedsRelogin(a.ID, "MiniMax 凭据链已被服务端作废（invalid_grant），需重新登录")
		}
		return false
	}
	a.Token = mustSeal(s, creds.AccessToken)
	a.RefreshToken = mustSeal(s, creds.RefreshToken)
	a.ExpiresAt = creds.ExpiresAt
	// 单次轮换：立即持久化（否则新 refreshToken 丢在内存，下轮 invalid_grant）
	s.persistTokens(a)
	s.Log("info", "MM", fmt.Sprintf("[%s] MiniMax token 已自动续期", a.Name))
	return true
}

// markNeedsRelogin 账号标记「需重新登录」：停用 + 写状态（调度器跳过，UI 单独分组）。
func (s *Service) markNeedsRelogin(id, msg string) {
	_ = s.Store.WithAccounts(func(list []store.Account) []store.Account {
		for i := range list {
			if list[i].ID == id && list[i].Enabled {
				list[i].Enabled = false
				list[i].LastResult = &store.Result{Status: "needs_relogin", Message: msg, At: store.NowISO()}
			}
		}
		return list
	})
	s.emitAccounts()
}

func (s *Service) mmCheckin(ctx context.Context, a store.Account) (string, string, int64) {
	a2 := a
	status, msg, amount := s.mmWithAuth(ctx, &a2, func(token string) (string, string, int64) {
		res, err := minimax.Checkin(ctx, token)
		if err != nil {
			if errors.Is(err, minimax.ErrAuth) {
				return "token_expired", "MiniMax 凭据已失效 (401)", 0
			}
			return "failed", err.Error(), 0
		}
		st := map[string]string{"checked-in": "ok", "already": "already", "failed": "failed"}[res.Status]
		if st == "" {
			st = "failed"
		}
		return st, res.Message, int64(res.Amount)
	})
	switch status {
	case "ok":
		s.Store.MarkClaimed(a.ID, store.DayKey(s.Now()), amount)
		s.refreshProviderBalance(a.ID)
	case "already":
		s.Store.MarkClaimed(a.ID, store.DayKey(s.Now()), 0)
	}
	return status, msg, amount
}

// ─── Trae ───

func (s *Service) traeCheckin(ctx context.Context, a store.Account) (string, string, int64) {
	tok, err := store.OpenText(s.Store.Box(), a.Token)
	if err != nil || tok == "" {
		return "failed", "读取本地凭据失败", 0
	}
	acc := &trae.Account{ID: a.ID, Token: tok, UID: a.UID, DeviceID: metaStr(a, "deviceId"), IsIntl: a.Region == "intl" || metaStr(a, "isIntl") == "true"}
	acc.Primary = s.traePrimary(a)
	res, err := acc.Checkin(ctx)
	if err != nil {
		if strings.Contains(err.Error(), "凭据已失效") {
			return "token_expired", err.Error(), 0
		}
		return "failed", err.Error(), 0
	}
	status := map[string]string{"checked-in": "ok", "already": "already", "no-activity": "no_card", "failed": "failed"}[res.Status]
	if status == "" {
		status = "failed"
	}
	switch status {
	case "ok":
		s.Store.MarkClaimed(a.ID, store.DayKey(s.Now()), int64(res.Amount))
		s.refreshProviderBalance(a.ID)
	case "already":
		s.Store.MarkClaimed(a.ID, store.DayKey(s.Now()), 0)
	}
	return status, res.Message, int64(res.Amount)
}

// traePrimary 同机多账号：同一真机 deviceId 只给首账号（按账号顺序），其余走派生设备号。
func (s *Service) traePrimary(a store.Account) bool {
	dev := metaStr(a, "deviceId")
	if dev == "" {
		return false
	}
	seen := map[string]bool{}
	for _, x := range s.Store.GetAccounts() {
		if x.ProviderID() != store.ProviderTrae || !x.Enabled {
			continue
		}
		d := metaStr(x, "deviceId")
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		if x.ID == a.ID {
			return true
		}
	}
	return false
}

// ─── 豆包 ───

func (s *Service) dbCheckin(ctx context.Context, a store.Account) (string, string, int64) {
	cookie, err := store.OpenText(s.Store.Box(), a.Cookie)
	if err != nil || cookie == "" {
		return "failed", "缺少豆包会话 cookie（请重新粘贴捕获）", 0
	}
	res, err := doubao.Checkin(ctx, cookie, a.UID)
	if err != nil {
		if strings.Contains(err.Error(), "会话已失效") {
			return "token_expired", err.Error(), 0
		}
		return "failed", err.Error(), 0
	}
	status := map[string]string{"checked-in": "ok", "already": "already", "no-activity": "no_card", "failed": "failed"}[res.Status]
	if status == "" {
		status = "failed"
	}
	switch status {
	case "ok":
		s.Store.MarkClaimed(a.ID, store.DayKey(s.Now()), int64(res.Amount))
		s.refreshProviderBalance(a.ID)
	case "already":
		s.Store.MarkClaimed(a.ID, store.DayKey(s.Now()), 0)
	}
	return status, res.Message, int64(res.Amount)
}

// refreshProviderBalance 刷新单账号额度（领取成功后用）。
// 调用位置：providerCheckin 系列（已持有该账号的 withAccountLock）→
// 必须直调不带锁版本，否则 sync.Mutex 不可重入会死锁。
func (s *Service) refreshProviderBalance(id string) {
	if err := s.refreshAccountLocked(id); err != nil {
		s.Log("warn", "WALLET", fmt.Sprintf("领取后刷新余额失败：%v", err))
	}
}

// ─── 额度刷新 ───

// refreshProvider 拉取账号额度并落盘（按 provider 分发）。
func (s *Service) refreshProvider(a store.Account) error {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	switch a.ProviderID() {
	case store.ProviderWorkBuddy, store.ProviderWorkBuddyIntl:
		return s.wbQuota(ctx, a)
	case store.ProviderMiniMax:
		return s.mmQuota(ctx, a)
	case store.ProviderTrae:
		return s.traeQuota(ctx, a)
	case store.ProviderDoubao:
		return s.dbQuota(ctx, a)
	case store.ProviderQoder, store.ProviderQoderCN:
		return s.qQuota(ctx, a)
	case store.ProviderMirasim, store.ProviderCatpaw, store.ProviderModelScope,
		store.ProviderLongCat, store.ProviderXiaomiMimo, store.ProviderRiver,
		store.ProviderLoomy, store.ProviderTokenHarbor:
		return s.webQuota(ctx, a)
	default:
		return fmt.Errorf("autoclaw 线请走 RefreshAccount")
	}
}

// markVerifiedIfPending 额度/验证成功后解除「导入未验证停用」状态（实测 BUG-K 收尾）：
// 验证失败入库的停用账号（needs_relogin/expired/network_error/rate_limited/verify_failed）
// 在任一额度拉取成功后自动复启用；用户手动停用的账号（last 状态非失败类）不受影响。
func (s *Service) markVerifiedIfPending(id string) {
	_ = s.Store.WithAccounts(func(list []store.Account) []store.Account {
		for i := range list {
			if list[i].ID != id || list[i].Enabled {
				continue
			}
			if list[i].LastResult != nil && IsFailureStatus(list[i].LastResult.Status) {
				list[i].Enabled = true
				list[i].LastResult = &store.Result{Status: "renewed", Message: "额度/验证成功，已自动复启用", At: store.NowISO()}
			}
		}
		return list
	})
}

func saveQuota(s *Service, id string, ws *store.WalletSet) error {
	now := store.NowISO()
	err := s.Store.WithAccounts(func(list []store.Account) []store.Account {
		for i := range list {
			if list[i].ID == id {
				list[i].Balance = ws
				list[i].BalanceFetchedAt = now
			}
		}
		return list
	})
	if err == nil {
		s.markVerifiedIfPending(id)
		s.emitAccounts()
	}
	return err
}

func (s *Service) wbQuota(ctx context.Context, a store.Account) error {
	wb, err := s.wbAccount(a)
	if err != nil {
		return err
	}
	a2 := a
	s.wbRefreshIfNeeded(ctx, &a2, wb)
	q, err := wb.Quota(ctx)
	if err != nil && (strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), "403")) {
		if wb.RefreshToken != "" && s.wbRefresh(ctx, &a2, wb) {
			q, err = wb.Quota(ctx)
		}
	}
	if err != nil {
		return err
	}
	ws := &store.WalletSet{Remaining: q.Remaining, Used: q.Used}
	if q.Remaining > 0 {
		ws.Total = int64(q.Remaining) // 卡片主数字口径：可用积分
	}
	for _, p := range q.Parts {
		ws.Parts = append(ws.Parts, map[string]any{
			"name": p.Name, "total": p.Total, "used": p.Used, "remaining": p.Remaining,
			"expires_at": p.ExpiresAt, "recurring": p.Recurring,
		})
	}
	if a2.ExpiresAt != a.ExpiresAt {
		_ = s.Store.WithAccounts(func(list []store.Account) []store.Account {
			for i := range list {
				if list[i].ID == a.ID {
					list[i].ExpiresAt = a2.ExpiresAt
					list[i].Token = a2.Token
					list[i].RefreshToken = a2.RefreshToken
				}
			}
			return list
		})
	}
	return saveQuota(s, a.ID, ws)
}

func (s *Service) mmQuota(ctx context.Context, a store.Account) error {
	a2 := a
	var q *minimax.Quota
	_, _, _ = s.mmWithAuth(ctx, &a2, func(token string) (string, string, int64) {
		var err error
		q, err = minimax.FetchQuota(ctx, token)
		if err != nil {
			if errors.Is(err, minimax.ErrAuth) {
				return "token_expired", "", 0
			}
			return "failed", err.Error(), 0
		}
		return "ok", "", 0
	})
	if q == nil {
		return errors.New("MiniMax 额度查询失败（凭据可能已失效）")
	}
	ws := &store.WalletSet{Remaining: q.Total, Plan: q.Plan, PlanExpAt: q.PlanExpAt}
	ws.Total = int64(q.Total)
	for _, p := range q.Parts {
		ws.Parts = append(ws.Parts, map[string]any{
			"name": p.Name, "total": p.Total, "used": p.Used, "remaining": p.Remaining, "recurring": p.Recurring,
		})
	}
	if a2.ExpiresAt != a.ExpiresAt {
		_ = s.Store.WithAccounts(func(list []store.Account) []store.Account {
			for i := range list {
				if list[i].ID == a.ID {
					list[i].ExpiresAt = a2.ExpiresAt
					list[i].Token = a2.Token
					list[i].RefreshToken = a2.RefreshToken
				}
			}
			return list
		})
	}
	return saveQuota(s, a.ID, ws)
}

func (s *Service) traeQuota(ctx context.Context, a store.Account) error {
	tok, err := store.OpenText(s.Store.Box(), a.Token)
	if err != nil || tok == "" {
		return fmt.Errorf("读取本地凭据失败")
	}
	acc := &trae.Account{ID: a.ID, Token: tok, UID: a.UID, DeviceID: metaStr(a, "deviceId"), IsIntl: a.Region == "intl" || metaStr(a, "isIntl") == "true"}
	acc.Primary = s.traePrimary(a)
	q, err := acc.Quota(ctx)
	if err != nil {
		return err
	}
	ws := &store.WalletSet{Remaining: q.Remaining, Used: q.Used, Plan: q.Plan, PlanExpAt: q.PlanExpAt}
	if q.Remaining > 0 {
		ws.Total = int64(q.Remaining)
	}
	for _, p := range q.Parts {
		ws.Parts = append(ws.Parts, map[string]any{
			"name": p.Name, "total": p.Total, "used": p.Used, "remaining": p.Remaining,
			"expires_at": p.ExpiresAt, "recurring": p.Recurring,
		})
	}
	return saveQuota(s, a.ID, ws)
}

func (s *Service) dbQuota(ctx context.Context, a store.Account) error {
	cookie, err := store.OpenText(s.Store.Box(), a.Cookie)
	if err != nil || cookie == "" {
		return fmt.Errorf("缺少豆包会话 cookie")
	}
	st, err := doubao.FetchStatus(ctx, cookie, a.UID)
	if err != nil {
		return err
	}
	if !st.Auth {
		return errors.New("豆包会话已失效，请重新粘贴 cookie 捕获")
	}
	ws := &store.WalletSet{Remaining: st.TotalAmount, Unit: "额度"}
	ws.Total = int64(st.TotalAmount)
	if st.HasTask {
		ws.Parts = append(ws.Parts, map[string]any{
			"name": "每日签到", "total": st.Reward,
			"remaining": map[bool]float64{true: st.Reward, false: 0}[st.CheckedIn],
			"recurring": true,
		})
	}
	return saveQuota(s, a.ID, ws)
}
