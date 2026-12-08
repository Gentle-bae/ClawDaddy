package core

import (
	"context"
	"errors"
	"fmt"
	"time"

	"clawdaddy/internal/api"
	"clawdaddy/internal/store"
)

// ─── 签到核心流程 ───

// CheckinOutcome 单账号签到结果（UI 展示）。
type CheckinOutcome struct {
	AccountID  string `json:"account_id"`
	Account    string `json:"account"`
	Status     string `json:"status"` // ok / already / no_card / failed / token_expired / disabled / skipped
	Message    string `json:"message"`
	Amount     int64  `json:"amount"`
	BizDate    string `json:"biz_date,omitempty"`
	StreakDays int64  `json:"streak_days,omitempty"`
	TookMs     int64  `json:"took_ms"`
}

// checkinOnce 对单账号执行一轮签到（不含重试；重试在外层）。
func (s *Service) checkinOnce(ctx context.Context, a store.Account, force bool) (*CheckinOutcome, *store.Account, *api.Client) {
	start := time.Now()
	out := &CheckinOutcome{AccountID: a.ID, Account: a.Name}
	fail := func(status, msg string) *CheckinOutcome {
		out.Status, out.Message = status, msg
		out.TookMs = time.Since(start).Milliseconds()
		return out
	}

	c, _, err := s.clientFor(a)
	if err != nil {
		return fail("failed", "读取本地凭据失败："+err.Error()), nil, nil
	}

	// 1. 读签到卡片
	card, env, err := c.CheckinCard(ctx)
	if err != nil {
		return fail("failed", "网络错误："+err.Error()), nil, c
	}
	if env != nil && env.Unauth() {
		// 2. token 失效 → 尝试刷新一次
		if refreshed := s.tryRefresh(ctx, &a, c); refreshed {
			card, env, err = c.CheckinCard(ctx)
			if err != nil {
				return fail("failed", "刷新后仍网络错误："+err.Error()), &a, c
			}
		}
		if env != nil && env.Unauth() {
			return fail("token_expired", "token 已失效且无法自动刷新（请重新获取 token 或补 refresh_token）"), &a, c
		}
	}
	if err != nil {
		return fail("failed", "网络错误："+err.Error()), &a, c
	}
	if env != nil && !env.OK() {
		return fail("failed", fmt.Sprintf("签到卡片读取失败（code=%d %s）", env.Code, env.Msg)), &a, c
	}
	if card == nil || !card.Visible {
		// v2 兜底：桌面端 asset-operation 卡片未下发时，走 CreditDaddy 主路径
		// （autoclaw-proxy task-complete，服务端幂等；实测网页端/桌面端灰度差异大）
		return s.checkinViaTaskComplete(ctx, &a, c, start)
	}

	today := store.DayKey(s.Now())
	bizDay := card.BizDate
	if bizDay == "" {
		bizDay = today
	}

	// 3. 幂等判断：本地日历 + 服务端状态双口径
	if !force {
		if s.Store.ClaimedDay(a.ID) == bizDay {
			return fail("already", "今日已领取（本地记录）"), &a, c
		}
	}
	if card.ClaimStatus == "claimed" {
		s.Store.MarkClaimed(a.ID, bizDay, 0)
		return fail("already", "今日已领取（服务端记录）"), &a, c
	}

	// 4. 领取（幂等 UUID 唯一可变输入；金额/连签全部服务端裁定）
	claim, cenv, err := c.CheckinClaim(ctx, api.NewUUID())
	if err != nil {
		return fail("failed", "网络错误："+err.Error()), &a, c
	}
	if cenv != nil && cenv.Unauth() {
		if s.tryRefresh(ctx, &a, c) {
			claim, cenv, err = c.CheckinClaim(ctx, api.NewUUID())
			if err != nil {
				return fail("failed", "刷新后网络错误："+err.Error()), &a, c
			}
		}
	}
	if cenv != nil && !cenv.OK() && claim.Outcome == "" {
		return fail("failed", fmt.Sprintf("领取失败（code=%d %s）", cenv.Code, cenv.Msg)), &a, c
	}

	switch claim.Outcome {
	case "success", "partial_success":
		out.Status = "ok"
		out.Amount = claim.Amount
		out.BizDate = claim.BizDate
		out.Message = fmt.Sprintf("领取成功 +%d 积分", claim.Amount)
		if claim.BizDate == "" {
			claim.BizDate = bizDay
		}
		s.Store.MarkClaimed(a.ID, claim.BizDate, claim.Amount)
		// 5. 登录日积分上报（对齐桌面端 daily_credits.claim：登录态转变时自动触发）
		if _, uerr := c.UserInfoReport(ctx); uerr == nil {
			s.Log("info", "CHECKIN", fmt.Sprintf("[%s] 登录日积分上报完成", a.Name))
		}
		// 6. 已完成任务领取（安全口径：只领 completed）
		if s.Store.GetSettings().AutoTaskClaim {
			s.claimCompletedTasks(ctx, &a, c)
		}
	case "already_claimed":
		out.Status = "already"
		out.Message = "今日已领取"
		s.Store.MarkClaimed(a.ID, bizDay, 0)
	case "processing":
		out.Status = "failed"
		out.Message = "服务端处理中（稍后自动重试）"
		return out, &a, c
	case "not_eligible":
		out.Status = "no_card"
		out.Message = "当前无领取资格（可能未开放）"
		return out, &a, c
	case "unauthenticated":
		out.Status = "token_expired"
		out.Message = "token 已失效且无法自动刷新"
		return out, &a, c
	default:
		out.Status = "failed"
		out.Message = claim.Message
		if out.Message == "" {
			out.Message = "未知错误"
		}
		return out, &a, c
	}

	// 领取成功后按设置自动刷新余额（领取后立刻可见最新积分）
	if out.Status == "ok" && s.Store.GetSettings().AutoRefreshBal {
		s.hydrateAndPersist(ctx, &a, c)
	}
	out.TookMs = time.Since(start).Milliseconds()
	return out, &a, c
}

// checkinViaTaskComplete CreditDaddy 主路径签到（autoclaw-proxy task-complete，服务端幂等）。
// used when asset-operation 卡片未下发（两套端点在客户端灰度间并存）。
func (s *Service) checkinViaTaskComplete(ctx context.Context, a *store.Account, c *api.Client, start time.Time) (*CheckinOutcome, *store.Account, *api.Client) {
	out := &CheckinOutcome{AccountID: a.ID, Account: a.Name}
	fail := func(status, msg string) *CheckinOutcome {
		out.Status, out.Message = status, msg
		out.TookMs = time.Since(start).Milliseconds()
		return out
	}
	res, env, err := c.TaskComplete(ctx, api.DailySigninTask)
	if err != nil {
		return fail("failed", "签到请求失败："+err.Error()), a, c
	}
	if env != nil && env.Unauth() {
		if s.tryRefresh(ctx, a, c) {
			res, env, err = c.TaskComplete(ctx, api.DailySigninTask)
			if err != nil {
				return fail("failed", "刷新后网络错误："+err.Error()), a, c
			}
		}
	}
	if res == nil {
		return fail("failed", "签到响应为空"), a, c
	}
	bizDay := store.DayKey(s.Now())
	switch res.Outcome {
	case "claimed":
		out.Status = "ok"
		out.Amount = res.Points
		out.BizDate = bizDay
		out.StreakDays = res.Streak
		out.Message = fmt.Sprintf("领取成功 +%d 积分", res.Points)
		if res.Streak > 0 {
			out.Message = fmt.Sprintf("领取成功 +%d 积分 · 连续 %d 天", res.Points, res.Streak)
		}
		s.Store.MarkClaimed(a.ID, bizDay, res.Points)
	case "already":
		out.Status = "already"
		out.Amount = res.Points
		out.BizDate = bizDay
		out.Message = "今日已领取"
		s.Store.MarkClaimed(a.ID, bizDay, 0)
	case "unauthenticated":
		return fail("token_expired", "token 已失效且无法自动刷新"), a, c
	default:
		// 台账兜底：任务行滞后于台账（实测 01:06 已入账而任务行仍 incomplete）
		if page, _, lerr := c.Ledgers(ctx, "", 20); lerr == nil && api.SignedInToday(page, s.Now()) {
			out.Status = "already"
			out.BizDate = bizDay
			out.Message = "今日已领取（台账确认）"
			s.Store.MarkClaimed(a.ID, bizDay, 0)
			out.TookMs = time.Since(start).Milliseconds()
			return out, a, c
		}
		msg := res.Message
		if env != nil && env.Msg != "" && msg == "" {
			msg = env.Msg
		}
		return fail("no_card", "签到端点无资格："+msg), a, c
	}
	// 成功后按设置自动刷新余额
	if out.Status == "ok" && s.Store.GetSettings().AutoRefreshBal {
		s.hydrateAndPersist(ctx, a, c)
	}
	out.TookMs = time.Since(start).Milliseconds()
	return out, a, c
}

// tryRefresh 用 refresh_token 续期并更新本地存储。成功返回 true。
func (s *Service) tryRefresh(ctx context.Context, a *store.Account, c *api.Client) bool {
	pair, env, err := c.RefreshWithFallback(ctx)
	if err != nil || pair == nil || pair.AccessToken == "" {
		if env != nil {
			s.Log("warn", "TOKEN", fmt.Sprintf("[%s] 刷新失败（code=%d %s）", a.Name, env.Code, env.Msg))
		}
		return false
	}
	a.Token = mustSeal(s, pair.AccessToken)
	if pair.RefreshToken != "" {
		a.RefreshToken = mustSeal(s, pair.RefreshToken)
	}
	c.Token = pair.AccessToken
	if pair.RefreshToken != "" {
		c.RefreshToken = pair.RefreshToken
	}
	if err := s.Store.PutAccount(*a); err != nil {
		s.Log("error", "TOKEN", "续期后写回失败："+err.Error())
		return true // token 在内存里已更新，本轮继续
	}
	s.Log("info", "TOKEN", fmt.Sprintf("[%s] token 已自动续期", a.Name))
	return true
}

// CheckinAccount 手动/自动签到单账号（带重试；非 AutoClaw 线按 provider 分发）。
// 并发防护（规范 §2.6）：进程内 per-account single-flight + 跨进程文件锁，
// 调度器轮与 UI 提交并发时同一账号绝不双刷（防止轮换式 refreshToken 互相作废）。
func (s *Service) CheckinAccount(id string, force bool) CheckinOutcome {
	var out CheckinOutcome
	withAccountLock(id, func() {
		withProcLock("checkin:"+id, func() {
			out = s.checkinAccountLocked(id, force)
		})
	})
	return out
}

func (s *Service) checkinAccountLocked(id string, force bool) CheckinOutcome {
	a, ok := s.Store.FindAccount(id)
	if !ok {
		return CheckinOutcome{AccountID: id, Status: "failed", Message: "账号不存在"}
	}
	if !a.Enabled {
		return CheckinOutcome{AccountID: id, Account: a.Name, Status: "disabled", Message: "账号已停用"}
	}
	// 非 AutoClaw 线：provider 自带幂等/重试语义，直接分发
	if !a.IsAutoClaw() {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		status, msg, amount := s.providerCheckin(ctx, a, force)
		out := CheckinOutcome{AccountID: a.ID, Account: a.Name, Status: status, Message: msg, Amount: amount}
		if status == "ok" {
			out.BizDate = store.DayKey(s.Now())
		}
		// 重新读库（provider 线可能在签到中刷新过 token，别用旧快照覆盖）
		if fresh, ok := s.Store.FindAccount(a.ID); ok {
			a = fresh
		}
		s.persistOutcome(&a, &out)
		s.emitAccounts()
		s.LogByOutcome(&out)
		return out
	}
	retries := s.Store.GetSettings().AutoRetry
	var out *CheckinOutcome
	for attempt := 0; attempt <= retries; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(2<<uint(attempt-1)) * time.Second) // 2s/4s/8s...
		}
		var updated *store.Account
		var c *api.Client
		out, updated, c = s.checkinOnce(s.ctx(), a, force)
		if updated != nil {
			a = *updated
			// 重试用新 token 对应的 client
			_ = c
		}
		if out.Status != "failed" {
			break
		}
	}
	s.persistOutcome(&a, out)
	s.emitAccounts()
	s.LogByOutcome(out)
	return *out
}

// CheckinAll 顺序签到全部启用账号（自动/手动共用；skipDone=true 时跳过今日已领）。
// 状态机（规范 §6）：needs_relogin / disabled 不参与自动签到（记 skipped 并说明原因）。
func (s *Service) CheckinAll(force bool, skipDone bool) []CheckinOutcome {
	accs := s.Store.GetAccounts()
	now := store.DayKey(s.Now())
	var outs []CheckinOutcome
	for _, a := range accs {
		if !a.Enabled {
			continue
		}
		if skipDone && a.LastCheckinDay == now &&
			a.LastResult != nil && (a.LastResult.Status == "ok" || a.LastResult.Status == "already") {
			outs = append(outs, CheckinOutcome{AccountID: a.ID, Account: a.Name, Status: "skipped", Message: "今日已领取，跳过"})
			continue
		}
		// 需重新登录/已过期的账号跳过自动签到（凭据已作废，重试只会空转+日志噪音）
		if st := AccountEffectiveState(a); skipDone && (st == "needs_relogin" || st == "expired") {
			outs = append(outs, CheckinOutcome{AccountID: a.ID, Account: a.Name, Status: "needs_relogin",
				Message: "凭据失效，已跳过自动签到（请在账号卡片点「重新登录」）"})
			continue
		}
		o := s.CheckinAccount(a.ID, force)
		outs = append(outs, o)
	}
	_ = s.Store.WithState(func(st *store.State) { st.LastTick = store.NowISO() })
	s.Emit("tick", outs)
	return outs
}

// persistOutcome 把结果写回账号记录。
func (s *Service) persistOutcome(a *store.Account, out *CheckinOutcome) {
	_ = s.Store.WithAccounts(func(list []store.Account) []store.Account {
		for i := range list {
			if list[i].ID == a.ID {
				list[i].LastResult = &store.Result{
					Status:  out.Status,
					Message: out.Message,
					Amount:  out.Amount,
					At:      store.NowISO(),
				}
				if out.Status == "ok" || out.Status == "already" {
					list[i].LastCheckin = store.NowISO()
					list[i].LastCheckinDay = out.BizDate
					if out.BizDate == "" {
						list[i].LastCheckinDay = store.DayKey(s.Now())
					}
				}
				// 同步 token 刷新结果（checkinOnce 里可能续期过）
				list[i].Token = a.Token
				list[i].RefreshToken = a.RefreshToken
			}
		}
		return list
	})
}

// LogByOutcome 结果转日志。
func (s *Service) LogByOutcome(out *CheckinOutcome) {
	switch out.Status {
	case "ok":
		s.Log("info", "CHECKIN", fmt.Sprintf("[%s] %s（+%d）", out.Account, out.Message, out.Amount))
	case "already", "skipped", "no_card", "disabled":
		s.Log("info", "CHECKIN", fmt.Sprintf("[%s] %s", out.Account, out.Message))
	case "token_expired":
		s.Log("warn", "CHECKIN", fmt.Sprintf("[%s] %s", out.Account, out.Message))
	default:
		s.Log("warn", "CHECKIN", fmt.Sprintf("[%s] 失败：%s", out.Account, out.Message))
	}
}

// ─── 余额 / 任务 / 流水 ───

// RefreshAccount 刷新余额+过期提醒+任务状态（不领取；按 provider 分发）。
// 进程内 per-account 互斥（与 CheckinAccount 同一把锁，防刷新与签到内同账号双写）。
func (s *Service) RefreshAccount(id string) error {
	var err error
	withAccountLock(id, func() {
		err = s.refreshAccountLocked(id)
	})
	return err
}

func (s *Service) refreshAccountLocked(id string) error {
	a, ok := s.Store.FindAccount(id)
	if !ok {
		return errors.New("账号不存在")
	}
	if !a.IsAutoClaw() {
		return s.refreshProvider(a)
	}
	c, _, err := s.clientFor(a)
	if err != nil {
		return err
	}
	return s.hydrateAndPersist(s.ctx(), &a, c)
}

// RefreshAll 全部刷新。
func (s *Service) RefreshAll() {
	for _, a := range s.Store.GetAccounts() {
		if a.Enabled {
			if err := s.RefreshAccount(a.ID); err != nil {
				s.Log("warn", "WALLET", fmt.Sprintf("[%s] 刷新失败：%v", a.Name, err))
			}
		}
	}
	s.emitAccounts()
}

// hydrateAccount 拉余额+任务写入内存记录（添加账号时用）。
func (s *Service) hydrateAccount(ctx context.Context, a *store.Account, c *api.Client) {
	ws, err := c.Wallets(ctx)
	if err == nil && ws != nil {
		a.Balance = toStoreWallet(ws)
		a.BalanceFetchedAt = store.NowISO()
		if exp, expAt, eerr := c.Expiring(ctx); eerr == nil {
			a.Balance.Expiring = exp
			if expAt != "" {
				a.Balance.ExpireAt = expAt
			}
		}
	}
	if tasks, env, terr := c.TasksStatus(ctx); terr == nil && env != nil && env.OK() {
		a.Tasks = toStoreTasks(tasks)
		a.TasksFetchedAt = store.NowISO()
	}
}

// hydrateAndPersist 拉余额+任务并落盘。
func (s *Service) hydrateAndPersist(ctx context.Context, a *store.Account, c *api.Client) error {
	s.hydrateAccount(ctx, a, c)
	err := s.Store.PutAccount(*a)
	if err != nil {
		return err
	}
	s.emitAccounts()
	return nil
}

func toStoreWallet(ws *api.WalletSet) *store.WalletSet {
	if ws == nil {
		return nil
	}
	out := &store.WalletSet{
		Total:    ws.Total,
		Daily:    ws.Daily,
		Monthly:  ws.Monthly,
		LongTerm: ws.LongTerm,
		Campaign: ws.Campaign,
		Source:   ws.RawSource,
	}
	for _, w := range ws.Wallets {
		out.Wallets = append(out.Wallets, map[string]any{
			"id": w.ID, "type": w.Type, "name": w.Name,
			"balance": w.Balance, "expires_at": w.ExpiresAt,
		})
	}
	return out
}

func toStoreTasks(tasks []*api.PointTask) []*store.TaskView {
	var out []*store.TaskView
	for _, t := range tasks {
		out = append(out, &store.TaskView{
			Code: t.Code, Description: t.Description, Reward: t.Reward,
			Completed: t.Completed, Claimed: t.Claimed, Progress: t.Progress,
		})
	}
	return out
}

// TaskClaim 手动领取指定任务（仅 completed 状态允许 —— 防止 W1 状态机锁死缺陷）。
func (s *Service) TaskClaim(id, code string) (string, error) {
	a, ok := s.Store.FindAccount(id)
	if !ok {
		return "", errors.New("账号不存在")
	}
	if !a.IsAutoClaw() {
		return "", fmt.Errorf("积分任务为 AutoClaw 线独占功能（%s 账号不适用）", store.ProviderLabel(a.ProviderID()))
	}
	c, _, err := s.clientFor(a)
	if err != nil {
		return "", err
	}
	// 领取前重查状态，确保 completed
	tasks, env, err := c.TasksStatus(s.ctx())
	if err != nil {
		return "", err
	}
	if env != nil && env.Unauth() {
		s.tryRefresh(s.ctx(), &a, c)
		tasks, env, err = c.TasksStatus(s.ctx())
	}
	if err != nil || env == nil || !env.OK() {
		return "", errors.New("任务状态读取失败")
	}
	var target *api.PointTask
	for _, t := range tasks {
		if t.Code == code {
			target = t
			break
		}
	}
	if target == nil {
		return "", errors.New("任务不存在（可能已下线）")
	}
	if !target.Completed {
		return "", fmt.Errorf("任务未完成，禁止领取（防止状态卡死）")
	}
	if target.Claimed {
		return "该任务此前已领取", nil
	}
	cenv, err := c.TaskClaim(s.ctx(), code, ClientVersion)
	if err != nil {
		return "", err
	}
	if !cenv.OK() {
		return "", fmt.Errorf("领取失败（code=%d %s）", cenv.Code, cenv.Msg)
	}
	s.Log("info", "TASK", fmt.Sprintf("[%s] 任务 %s 领取成功（奖励 %d）", a.Name, target.Description, target.Reward))
	_ = s.hydrateAndPersist(s.ctx(), &a, c)
	return "领取成功", nil
}

// claimCompletedTasks 自动领取所有已完成且未领取的任务。
func (s *Service) claimCompletedTasks(ctx context.Context, a *store.Account, c *api.Client) {
	tasks, env, err := c.TasksStatus(ctx)
	if err != nil || env == nil || !env.OK() {
		return
	}
	for _, t := range tasks {
		if t.Completed && !t.Claimed && t.Code != "" {
			if cenv, err := c.TaskClaim(ctx, t.Code, ClientVersion); err == nil && cenv.OK() {
				s.Log("info", "TASK", fmt.Sprintf("[%s] 任务 %s 自动领取（+%d）", a.Name, t.Description, t.Reward))
			}
		}
	}
}

// Ledgers 流水分页。
func (s *Service) Ledgers(id, cursor string) (*api.LedgerPage, error) {
	a, ok := s.Store.FindAccount(id)
	if !ok {
		return nil, errors.New("账号不存在")
	}
	if !a.IsAutoClaw() {
		return nil, fmt.Errorf("积分流水为 AutoClaw 线独占功能（%s 账号不适用）", store.ProviderLabel(a.ProviderID()))
	}
	c, _, err := s.clientFor(a)
	if err != nil {
		return nil, err
	}
	page, env, err := c.Ledgers(s.ctx(), cursor, 15)
	if err != nil {
		return nil, err
	}
	if env != nil && env.Unauth() {
		s.tryRefresh(s.ctx(), &a, c)
		page, env, err = c.Ledgers(s.ctx(), cursor, 15)
	}
	if env != nil && !env.OK() {
		return nil, fmt.Errorf("流水读取失败（code=%d %s）", env.Code, env.Msg)
	}
	return page, nil
}

// ctx 任务上下文（预留取消传播）。
func (s *Service) ctx() context.Context {
	// 修复：原实现每次调用起一个 goroutine 等 stopped/60s，高频调用（TaskClaim/Ledgers）
	// 会短暂堆积 goroutine。超时自动 cancel 本身已回收资源；Close 后不再起新 goroutine。
	if s.isStopped() {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		return ctx
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	s.ctxCancelsMu.Lock()
	s.ctxCancels = append(s.ctxCancels, cancel)
	s.ctxCancelsMu.Unlock()
	return ctx
}

func (s *Service) isStopped() bool {
	select {
	case <-s.stopped:
		return true
	default:
		return false
	}
}
