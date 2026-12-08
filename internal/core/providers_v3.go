package core

// ─── 多产品线 v3：Qoder / webline（cookie-token 会话线）分发 ───
//
// 签到：qoder（campaigns claim）
// 额度：全部产品线都支持卡片级「刷新额度」
// 刷新：mirasim / river token 单次轮换自动续期并立即落盘

import (
	"context"
	"fmt"
	"strings"
	"time"

	"clawdaddy/internal/api"
	"clawdaddy/internal/qoder"
	"clawdaddy/internal/store"
	"clawdaddy/internal/webline"
)

// ─── Qoder ───

func (s *Service) qoderClientFor(a store.Account) *qoder.Client {
	region := a.Region
	if region == "" {
		region = metaStr(a, "region")
	}
	if region != qoder.RegionCN {
		region = qoder.RegionIntl
	}
	mid := metaStr(a, "machineId")
	if mid == "" {
		mid = a.DeviceID
	}
	return qoder.New(region, mustOpen(s, a.Token), mid)
}

func (s *Service) qCheckin(ctx context.Context, a store.Account) (string, string, int64) {
	c := s.qoderClientFor(a)
	res, err := c.Checkin(ctx)
	if err != nil {
		if qoder.AuthDead(err) {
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

func (s *Service) qQuota(ctx context.Context, a store.Account) error {
	c := s.qoderClientFor(a)
	q, err := c.FetchQuota(ctx)
	if err != nil {
		return err
	}
	ws := &store.WalletSet{Remaining: q.Remaining, Used: q.Used, Unit: "Credits"}
	ws.Total = int64(q.Total)
	if q.Exceeded && q.Remaining <= 0 {
		ws.Remaining = 0
	}
	for _, p := range q.Parts {
		ws.Parts = append(ws.Parts, map[string]any{
			"name": p.Name, "total": p.Total, "used": p.Used, "remaining": p.Remaining,
			"expires_at": p.ExpiresAt, "recurring": p.Recurring,
		})
	}
	return saveQuota(s, a.ID, ws)
}

// ─── webline 会话线 ───

// mmQuotaRefreshIfNeeded mirasim 临期刷新（单次轮换立即落盘）。
func (s *Service) miraRefreshIfNeeded(ctx context.Context, a *store.Account, cl *webline.MirasimClient) bool {
	if cl.RefreshToken == "" || !cl.IsExpired(a.ExpiresAt) {
		return false
	}
	creds, err := cl.Refresh(ctx)
	if err != nil {
		s.Log("warn", "MS", fmt.Sprintf("[%s] Mirasim token 刷新失败：%v", a.Name, err))
		return false
	}
	a.Token = mustSeal(s, creds.AccessToken)
	a.RefreshToken = mustSeal(s, creds.RefreshToken)
	a.ExpiresAt = creds.ExpiresAt
	cl.Token = creds.AccessToken
	cl.RefreshToken = creds.RefreshToken
	s.persistTokens(a)
	s.Log("info", "MS", fmt.Sprintf("[%s] Mirasim token 已自动续期", a.Name))
	return true
}

// webQuota webline 线额度分发（含 mirasim/river 自动续期；River 刷新内嵌在 webline.FetchBalance 通道 2）。
func (s *Service) webQuota(ctx context.Context, a store.Account) error {
	switch a.ProviderID() {
	case store.ProviderMirasim:
		return s.miraQuota(ctx, a)
	case store.ProviderCatpaw:
		return s.catpawQuota(ctx, a)
	case store.ProviderModelScope:
		return s.modelscopeQuota(ctx, a)
	case store.ProviderLongCat:
		return s.longcatQuota(ctx, a)
	case store.ProviderXiaomiMimo:
		return s.mimoQuota(ctx, a)
	case store.ProviderRiver:
		return s.riverQuota(ctx, a)
	case store.ProviderLoomy:
		return s.loomyQuota(ctx, a)
	case store.ProviderTokenHarbor:
		return s.tokenharborQuota(ctx, a)
	}
	return fmt.Errorf("不支持的产品线：%s", a.ProviderID())
}

func (s *Service) miraQuota(ctx context.Context, a store.Account) error {
	a2 := a
	cl := &webline.MirasimClient{Token: mustOpen(s, a.Token), RefreshToken: mustOpen(s, a.RefreshToken)}
	if cl.IsExpired(a.ExpiresAt) {
		s.miraRefreshIfNeeded(ctx, &a2, cl)
	}
	q, err := cl.FetchQuota(ctx)
	if err != nil && webline.AuthDead(err) && cl.RefreshToken != "" {
		// 401 → 强制刷新重试一次（临时覆写临期判断：直接调 Refresh 链路）
		if creds, rerr := cl.Refresh(ctx); rerr == nil {
			a2.Token = mustSeal(s, creds.AccessToken)
			a2.RefreshToken = mustSeal(s, creds.RefreshToken)
			a2.ExpiresAt = creds.ExpiresAt
			cl.Token = creds.AccessToken
			cl.RefreshToken = creds.RefreshToken
			s.persistTokens(&a2)
			q, err = cl.FetchQuota(ctx)
		}
	}
	if err != nil {
		return err
	}
	ws := &store.WalletSet{Remaining: q.Remaining, Used: q.Used, Unit: q.Unit, Plan: q.Plan}
	ws.Total = int64(q.Total)
	for _, p := range q.Parts {
		ws.Parts = append(ws.Parts, map[string]any{
			"name": p.Name, "total": p.Total, "used": p.Used, "remaining": p.Remaining,
			"expires_at": p.ExpiresAt, "recurring": p.Recurring,
		})
	}
	if a2.ExpiresAt != a.ExpiresAt && a2.Token != "" {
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

func (s *Service) catpawQuota(ctx context.Context, a store.Account) error {
	cl := &webline.CatpawClient{Token: mustOpen(s, a.Token)}
	q, err := cl.FetchQuota(ctx)
	if err != nil {
		return err
	}
	ws := &store.WalletSet{Remaining: q.Remaining, Unit: q.Unit, Plan: q.Plan, PlanExpAt: q.PlanExpAt}
	ws.Total = int64(q.Total)
	for _, p := range q.Parts {
		ws.Parts = append(ws.Parts, map[string]any{
			"name": p.Name, "total": p.Total, "remaining": p.Remaining, "expires_at": p.ExpiresAt,
		})
	}
	return saveQuota(s, a.ID, ws)
}

func (s *Service) modelscopeQuota(ctx context.Context, a store.Account) error {
	cookie := mustOpen(s, a.Cookie)
	q, err := webline.FetchModelScopeQuota(ctx, cookie)
	if err != nil {
		return err
	}
	return saveQuota(s, a.ID, wsFromWebQuota(q))
}

func (s *Service) longcatQuota(ctx context.Context, a store.Account) error {
	cookie := mustOpen(s, a.Cookie)
	q, err := webline.FetchLongcatQuota(ctx, cookie)
	if err != nil {
		return err
	}
	return saveQuota(s, a.ID, wsFromWebQuota(q))
}

func (s *Service) mimoQuota(ctx context.Context, a store.Account) error {
	cookie := mustOpen(s, a.Cookie)
	_, q, err := webline.FetchMimoBalance(ctx, cookie, a.UID)
	if err != nil {
		return err
	}
	return saveQuota(s, a.ID, wsFromWebQuota(q))
}

func (s *Service) riverQuota(ctx context.Context, a store.Account) error {
	cl := &webline.RiverClient{Session: webline.RiverSession{
		AccessToken:  mustOpen(s, a.Token),
		RefreshToken: mustOpen(s, a.RefreshToken),
		Cookie:       mustOpen(s, a.Cookie),
		ClientID:     metaStr(a, "workosClientId"),
		AuthBase:     metaStr(a, "workosAuthBase"),
	}}
	bal, _, ns, err := cl.FetchBalance(ctx)
	if err != nil {
		return err
	}
	if ns != nil {
		_ = s.Store.WithAccounts(func(list []store.Account) []store.Account {
			for i := range list {
				if list[i].ID == a.ID {
					list[i].Token = mustSeal(s, ns.AccessToken)
					list[i].RefreshToken = mustSeal(s, ns.RefreshToken)
					if ns.Cookie != "" {
						list[i].Cookie = mustSeal(s, ns.Cookie)
					}
					list[i].ExpiresAt = ns.ExpiresAt
					list[i].Meta = mergeMeta(list[i].Meta, map[string]any{
						"workosClientId": ns.ClientID, "workosAuthBase": ns.AuthBase})
				}
			}
			return list
		})
		s.Log("info", "RIVER", fmt.Sprintf("[%s] River 会话已自动续期", a.Name))
	}
	ws := &store.WalletSet{Remaining: bal, Unit: "USD", Plan: "免费额度余额"}
	ws.Total = int64(bal)
	ws.Parts = append(ws.Parts, map[string]any{"name": "Balance (USD)", "total": bal, "remaining": bal})
	return saveQuota(s, a.ID, ws)
}

func (s *Service) loomyQuota(ctx context.Context, a store.Account) error {
	cl := &webline.LoomyClient{Session: mustOpen(s, a.Token)}
	pts, err := cl.FetchPoints(ctx)
	if err != nil {
		return err
	}
	return saveQuota(s, a.ID, wsFromWebQuota(pts.PointsQuota()))
}

func (s *Service) tokenharborQuota(ctx context.Context, a store.Account) error {
	cookie := mustOpen(s, a.Cookie)
	ch, err := webline.ProbeTokenHarbor(ctx, cookie)
	if err != nil {
		return err
	}
	return saveQuota(s, a.ID, wsFromWebQuota(webline.TokenHarborQuota(ch)))
}

func wsFromWebQuota(q *webline.Quota) *store.WalletSet {
	ws := &store.WalletSet{Remaining: q.Remaining, Used: q.Used, Unit: q.Unit,
		Plan: q.Plan, PlanExpAt: q.PlanExpAt}
	ws.Total = int64(q.Total)
	for _, p := range q.Parts {
		ws.Parts = append(ws.Parts, map[string]any{
			"name": p.Name, "total": p.Total, "used": p.Used, "remaining": p.Remaining,
			"expires_at": p.ExpiresAt, "recurring": p.Recurring,
		})
	}
	return ws
}

// mustOpen 解密 token/cookie（失败返回空串）。
func mustOpen(s *Service, sealed string) string {
	if sealed == "" {
		return ""
	}
	v, err := store.OpenText(s.Store.Box(), sealed)
	if err != nil {
		return ""
	}
	return v
}

// ─── v3 添加：身份验证（token/cookie 粘贴线） ───

// VerifyQoderToken 按 region 验证 dt-/pt- token。
func VerifyQoderToken(ctx context.Context, region, token string) (*qoder.Profile, error) {
	if region != qoder.RegionCN {
		region = qoder.RegionIntl
	}
	return qoder.New(region, token, "").UserInfo(ctx)
}

// VerifyMirasimToken mirasim me。
func VerifyMirasimToken(ctx context.Context, token string) (*webline.MirasimProfile, error) {
	return (&webline.MirasimClient{Token: token}).FetchProfile(ctx)
}

// VerifyCatpawToken 妙手 current-user。
func VerifyCatpawToken(ctx context.Context, token string) (*webline.CatpawProfile, error) {
	return (&webline.CatpawClient{Token: token}).FetchProfile(ctx)
}

// VerifyLoomySession loomy baseInfo。
func VerifyLoomySession(ctx context.Context, session string) (string, string, string, error) {
	return (&webline.LoomyClient{Session: session}).BaseInfo(ctx)
}

// WebVerifyFunc cookie 线验证签名。
type WebVerifyFunc func(ctx context.Context, cookie string) (uid, name, email string, err error)

// VerifyCookieLine cookie 线统一验证（探测即验证）。
func VerifyCookieLine(ctx context.Context, provider, cookie string) (uid, name, email string, err error) {
	switch provider {
	case store.ProviderModelScope:
		p, verr := webline.FetchModelScopeProfile(ctx, cookie)
		if verr != nil {
			return "", "", "", verr
		}
		return p.ID, firstNonEmptyStr(p.Name, p.Email), p.Email, nil
	case store.ProviderLongCat:
		return webline.FetchLongcatProfile(ctx, cookie)
	case store.ProviderXiaomiMimo:
		p, verr := webline.FetchMimoProfile(ctx, cookie)
		if verr != nil {
			return "", "", "", verr
		}
		return p.UserID, p.UserName, "", nil
	case store.ProviderTokenHarbor:
		ch, verr := webline.ProbeTokenHarbor(ctx, cookie)
		if verr != nil {
			return "", "", "", verr
		}
		return ch.Email, ch.Email, ch.Email, nil
	}
	return "", "", "", fmt.Errorf("不支持的产品线：%s", provider)
}

// AddCookieAccount cookie 线粘贴添加（探测即验证；同 uid 原位更新）。
func (s *Service) AddCookieAccount(provider, cookie, name string) (*store.Account, error) {
	cookie = strings.TrimSpace(cookie)
	if cookie == "" {
		return nil, fmt.Errorf("cookie 不能为空（网页登录后 F12 复制请求头 Cookie 整串）")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	uid, vname, email, err := VerifyCookieLine(ctx, provider, cookie)
	if err != nil {
		return nil, fmt.Errorf("会话验证失败：%v", err)
	}
	if existing, ok := s.Store.FindAccountByProviderUID(provider, uid); ok {
		_ = s.Store.WithAccounts(func(list []store.Account) []store.Account {
			for i := range list {
				if list[i].ID == existing.ID {
					list[i].Cookie = mustSeal(s, cookie)
					list[i].LastResult = &store.Result{Status: "renewed", Message: "会话已更新", At: store.NowISO()}
				}
			}
			return list
		})
		s.emitAccounts()
		return &existing, nil
	}
	display := strings.TrimSpace(name)
	if display == "" {
		display = firstNonEmptyStr(vname, store.ProviderLabel(provider)+" "+shortUID(uid))
	}
	a := store.Account{
		ID:        api.NewUUID(),
		Name:      display,
		Provider:  provider,
		Cookie:    mustSeal(s, cookie),
		UID:       uid,
		Email:     email,
		Source:    "cookie-paste",
		Enabled:   true,
		CreatedAt: store.NowISO(),
	}
	if err := s.Store.PutAccount(a); err != nil {
		return nil, err
	}
	s.Submit(func() { _ = s.refreshProvider(a) })
	s.Log("info", "ACCOUNT", fmt.Sprintf("%s 账号已添加：%s", store.ProviderLabel(provider), display))
	s.emitAccounts()
	return &a, nil
}
