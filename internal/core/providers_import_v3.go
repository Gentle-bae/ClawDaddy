package core

// ─── v3 本机导入：CatPaw / Loomy / Mirasim / Qoder（CreditDaddy 各 *Local.js 移植） ───
//
// 白名单纪律：只读各产品线的凭据文件（catx-credential.json /
// auth-session.json / setting.json / IDE 数据目录 token 正则），绝不全量扫描。
// 只读纪律：绝不写客户端文件；日志/报告全脱敏。

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"clawdaddy/internal/api"
	"clawdaddy/internal/qoder"
	"clawdaddy/internal/store"
	"clawdaddy/internal/webline"
)

// ─── 收集入口（importProviders 挂载） ───

// collectV3Cands 四条新线的本机候选收集（ZCode 产品线已按用户决定整条移除，见施工单 §13）。
func (s *Service) collectV3Cands(rep *ImportReport) []candProvider {
	var out []candProvider
	out = append(out, s.collectCatpawCands(rep)...)
	out = append(out, s.collectLoomyCands(rep)...)
	out = append(out, s.collectMirasimCands(rep)...)
	out = append(out, s.collectQoderCands(rep)...)
	return out
}

// collectCatpawCands %APPDATA%\catpaw-moon\catx-credential.json（MachineGuid AES-GCM）。
func (s *Service) collectCatpawCands(rep *ImportReport) []candProvider {
	var out []candProvider
	tok, detail, err := catpawLocalToken()
	if err != nil {
		if !strings.Contains(err.Error(), "未安装") && !strings.Contains(err.Error(), "未找到") {
			rep.Notes = append(rep.Notes, "妙手："+err.Error())
		}
		return out
	}
	rep.Sources = append(rep.Sources, "妙手："+detail)
	out = append(out, candProvider{
		Provider: store.ProviderCatpaw,
		Token:    tok,
		Detail:   "妙手：catx-credential.json（已解密）",
	})
	return out
}

// collectLoomyCands C:\Users\Public\Loomy\<UserHash>\userData\auth-session.json（明文）。
func (s *Service) collectLoomyCands(rep *ImportReport) []candProvider {
	var out []candProvider
	session, uid, phone, err := webline.ScanLocalLoomy("")
	if err != nil {
		if !strings.Contains(err.Error(), "未找到") {
			rep.Notes = append(rep.Notes, "Loomy："+err.Error())
		}
		return out
	}
	rep.Sources = append(rep.Sources, "Loomy："+webline.LocalPath(""))
	name := ""
	if phone != "" {
		name = "Loomy（" + maskPhoneView(phone) + "）"
	}
	out = append(out, candProvider{
		Provider: store.ProviderLoomy,
		Token:    session,
		UID:      uid,
		Name:     name,
		Detail:   "Loomy：auth-session.json（已登录）",
		Meta:     map[string]any{"phone": phone},
	})
	return out
}

// collectMirasimCands ~/.mirasim/setting.json（mrs1 AES-GCM，key 来自 secret.key DPAPI）。
func (s *Service) collectMirasimCands(rep *ImportReport) []candProvider {
	var out []candProvider
	tok, ref, uid, name, expSec, detail, err := mirasimLocalCreds()
	if err != nil {
		if !strings.Contains(err.Error(), "未安装") && !strings.Contains(err.Error(), "未找到") {
			rep.Notes = append(rep.Notes, "Mirasim："+err.Error())
		}
		return out
	}
	rep.Sources = append(rep.Sources, "Mirasim："+detail)
	c := candProvider{
		Provider: store.ProviderMirasim,
		Token:    tok,
		Refresh:  ref,
		UID:      uid,
		Name:     name,
		Detail:   "Mirasim：setting.json（已解密）",
	}
	if expSec > 0 {
		c.ExpiresAt = time.Unix(expSec, 0).UTC().Format(time.RFC3339)
	}
	out = append(out, c)
	return out
}

// collectQoderCands Qoder IDE / CLI 数据目录 dt-/pt- token 扫描（≤6s 上限）。
func (s *Service) collectQoderCands(rep *ImportReport) []candProvider {
	var out []candProvider
	tokens, sources, notes := qoder.ScanLocalTokens()
	for _, n := range notes {
		rep.Notes = append(rep.Notes, "Qoder："+n)
	}
	if len(sources) == 0 {
		return out
	}
	for _, src := range sources {
		rep.Sources = append(rep.Sources, "Qoder："+src)
	}
	if len(tokens) == 0 {
		return out
	}
	// 最多 10 个候选（去重后），区域探测在 verify 阶段做
	for i, tok := range tokens {
		if i >= 10 {
			rep.Notes = append(rep.Notes, fmt.Sprintf("Qoder：候选超过 10 个，已截断（共 %d）", len(tokens)))
			break
		}
		out = append(out, candProvider{
			Provider: store.ProviderQoder,
			Token:    tok,
			Detail:   fmt.Sprintf("Qoder：IDE token（dt-/pt- 候选 %d）", i+1),
		})
	}
	return out
}

// ─── 验证入库（verifyStoreCandidate 挂载） ───

// verifyStoreV3 新线候选验证入库。
func (s *Service) verifyStoreV3(ctx context.Context, c candProvider) (string, error) {
	switch c.Provider {
	case store.ProviderCatpaw:
		return s.storeGenericToken(ctx, c, func(ctx context.Context) (uid, name, email string, err error) {
			p, e := webline.CatpawVerifier{Token: c.Token}.Verify(ctx)
			if e != nil {
				return "", "", "", e
			}
			return p.UserID, p.Name, "", nil
		})
	case store.ProviderLoomy:
		return s.storeGenericToken(ctx, c, func(ctx context.Context) (uid, name, email string, err error) {
			uid2, _, nick, e := webline.VerifyLoomy(ctx, c.Token)
			if e != nil {
				return "", "", "", e
			}
			return uid2, nick, "", nil
		})
	case store.ProviderMirasim:
		return s.storeMirasimLocal(ctx, c)
	case store.ProviderQoder:
		return s.storeQoderLocal(ctx, c)
	}
	return "", fmt.Errorf("未知产品线 %s", c.Provider)
}

// sha256Short token 指纹（去重标记）。
func sha256Short(v string) []byte {
	sum := sha256.Sum256([]byte(v))
	return sum[:4]
}

// storeGenericToken 通用 token 线入库（verify 回调提供身份）。
func (s *Service) storeGenericToken(ctx context.Context, c candProvider, verify func(ctx context.Context) (uid, name, email string, err error)) (string, error) {
	uid, vname, email, err := verify(ctx)
	if err != nil {
		return "", err
	}
	if uid == "" {
		uid = c.UID
	}
	if existing, ok := s.Store.FindAccountByProviderUID(c.Provider, uid); ok {
		_ = s.Store.WithAccounts(func(list []store.Account) []store.Account {
			for i := range list {
				if list[i].ID == existing.ID {
					list[i].Token = mustSeal(s, c.Token)
					list[i].LastResult = &store.Result{Status: "renewed", Message: "登录态已从本机更新", At: store.NowISO()}
				}
			}
			return list
		})
		s.Log("info", "IMPORT", fmt.Sprintf("%s 凭据已更新：%s（%s）", store.ProviderLabel(c.Provider), existing.Name, c.Detail))
		return existing.Name, nil
	}
	name := firstNonEmptyStr(c.Name, vname, store.ProviderLabel(c.Provider)+" "+shortUID(uid))
	a := store.Account{
		ID:        api.NewUUID(),
		Name:      name,
		Provider:  c.Provider,
		Token:     mustSeal(s, c.Token),
		UID:       uid,
		Email:     email,
		Source:    "local-import",
		Enabled:   true,
		CreatedAt: store.NowISO(),
		Meta:      c.Meta,
	}
	if err := s.Store.PutAccount(a); err != nil {
		return "", err
	}
	s.Submit(func() { _ = s.refreshProvider(a) })
	s.Log("info", "IMPORT", fmt.Sprintf("%s 新账号已导入：%s（%s）", store.ProviderLabel(c.Provider), name, c.Detail))
	return name, nil
}

// storeMirasimLocal Mirasim 本机凭据入库（me 验证）。
func (s *Service) storeMirasimLocal(ctx context.Context, c candProvider) (string, error) {
	cl := &webline.MirasimClient{Token: c.Token, RefreshToken: c.Refresh}
	p, err := cl.FetchProfile(ctx)
	if err != nil {
		return "", fmt.Errorf("auth/me 验证失败：%v", err)
	}
	uid := firstNonEmptyStr(c.UID, p.ID)
	if existing, ok := s.Store.FindAccountByProviderUID(store.ProviderMirasim, uid); ok {
		_ = s.Store.WithAccounts(func(list []store.Account) []store.Account {
			for i := range list {
				if list[i].ID == existing.ID {
					list[i].Token = mustSeal(s, c.Token)
					if c.Refresh != "" {
						list[i].RefreshToken = mustSeal(s, c.Refresh)
					}
					list[i].ExpiresAt = firstNonEmptyStr(c.ExpiresAt, cl.ExpiresAt())
					list[i].LastResult = &store.Result{Status: "renewed", Message: "登录态已从本机更新", At: store.NowISO()}
				}
			}
			return list
		})
		s.Log("info", "IMPORT", fmt.Sprintf("Mirasim 凭据已更新：%s（%s）", existing.Name, c.Detail))
		return existing.Name, nil
	}
	name := firstNonEmptyStr(c.Name, p.Name, "Mirasim_"+shortUID(uid))
	a := store.Account{
		ID:           api.NewUUID(),
		Name:         name,
		Provider:     store.ProviderMirasim,
		Token:        mustSeal(s, c.Token),
		RefreshToken: mustSeal(s, c.Refresh),
		UID:          uid,
		Email:        p.Email,
		Source:       "local-import",
		Enabled:      true,
		CreatedAt:    store.NowISO(),
		ExpiresAt:    firstNonEmptyStr(c.ExpiresAt, cl.ExpiresAt()),
		Meta:         c.Meta,
	}
	if err := s.Store.PutAccount(a); err != nil {
		return "", err
	}
	s.Submit(func() { _ = s.refreshProvider(a) })
	s.Log("info", "IMPORT", fmt.Sprintf("Mirasim 新账号已导入：%s（%s）", name, c.Detail))
	return name, nil
}

// storeQoderLocal Qoder IDE token 入库（区域自动探测：先 intl 后 cn）。
func (s *Service) storeQoderLocal(ctx context.Context, c candProvider) (string, error) {
	regions := []string{qoder.RegionIntl, qoder.RegionCN}
	if qoder.IsPAT(c.Token) {
		// pt- 无区域信息，双区试探
	} else {
		// dt- 按 IDE 安装目录习惯：默认国际版优先
	}
	var p *qoder.Profile
	var region string
	var lastErr error
	for _, rg := range regions {
		prof, err := VerifyQoderToken(ctx, rg, c.Token)
		if err == nil {
			p, region = prof, rg
			break
		}
		lastErr = err
	}
	if p == nil {
		return "", fmt.Errorf("Qoder token 验证失败（双区均失败：%v）", lastErr)
	}
	uid := firstNonEmptyStr(c.UID, p.ID)
	provider := store.ProviderQoder
	if region == qoder.RegionCN {
		provider = store.ProviderQoderCN
	}
	mid := newQoderMachineID()
	if existing, ok := s.Store.FindAccountByProviderUID(provider, uid); ok {
		_ = s.Store.WithAccounts(func(list []store.Account) []store.Account {
			for i := range list {
				if list[i].ID == existing.ID {
					list[i].Token = mustSeal(s, c.Token)
					list[i].Region = region
					list[i].Meta = mergeMeta(list[i].Meta, map[string]any{"region": region, "machineId": mid})
					list[i].LastResult = &store.Result{Status: "renewed", Message: "登录态已从本机更新", At: store.NowISO()}
				}
			}
			return list
		})
		s.Log("info", "IMPORT", fmt.Sprintf("Qoder 凭据已更新：%s（%s）", existing.Name, c.Detail))
		return existing.Name, nil
	}
	name := firstNonEmptyStr(c.Name, p.DisplayName(), "Qoder "+shortUID(uid))
	a := store.Account{
		ID:        api.NewUUID(),
		Name:      name,
		Provider:  provider,
		Token:     mustSeal(s, c.Token),
		UID:       uid,
		Email:     p.Email,
		Region:    region,
		Source:    "local-import",
		Enabled:   true,
		CreatedAt: store.NowISO(),
		Meta:      map[string]any{"region": region, "machineId": mid},
	}
	if err := s.Store.PutAccount(a); err != nil {
		return "", err
	}
	s.Submit(func() { _ = s.refreshProvider(a) })
	s.Log("info", "IMPORT", fmt.Sprintf("Qoder 新账号已导入：%s（%s 区域）", name, region))
	return name, nil
}

// ─── token/cookie 粘贴添加（v3 线） ───

// AddV3TokenAccount token 粘贴添加（qoder/mirasim/catpaw/loomy/river）。
func (s *Service) AddV3TokenAccount(provider, token, refreshToken, name string) (*store.Account, error) {
	tok := strings.TrimSpace(token)
	if tok == "" {
		return nil, errors.New("token 不能为空")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	switch provider {
	case store.ProviderQoder, store.ProviderQoderCN:
		region := qoder.RegionIntl
		if provider == store.ProviderQoderCN {
			region = qoder.RegionCN
		}
		p, err := VerifyQoderToken(ctx, region, tok)
		if err != nil {
			return nil, fmt.Errorf("token 验证失败：%v", err)
		}
		mid := newQoderMachineID()
		display := firstNonEmptyStr(strings.TrimSpace(name), p.DisplayName(), "Qoder "+shortUID(p.ID))
		a := store.Account{
			ID: api.NewUUID(), Name: display, Provider: provider,
			Token: mustSeal(s, tok), UID: p.ID, Email: p.Email,
			Region: region, Source: "manual", Enabled: true, CreatedAt: store.NowISO(),
			Meta: map[string]any{"region": region, "machineId": mid},
		}
		if err := s.Store.PutAccount(a); err != nil {
			return nil, err
		}
		s.Submit(func() { _ = s.refreshProvider(a) })
		s.emitAccounts()
		return &a, nil
	case store.ProviderMirasim:
		cl := &webline.MirasimClient{Token: tok, RefreshToken: refreshToken}
		p, err := cl.FetchProfile(ctx)
		if err != nil {
			return nil, fmt.Errorf("token 验证失败：%v", err)
		}
		display := firstNonEmptyStr(strings.TrimSpace(name), p.Name, "Mirasim_"+shortUID(p.ID))
		a := store.Account{
			ID: api.NewUUID(), Name: display, Provider: store.ProviderMirasim,
			Token: mustSeal(s, tok), RefreshToken: mustSeal(s, refreshToken),
			UID: p.ID, Email: p.Email, Source: "manual", Enabled: true,
			CreatedAt: store.NowISO(), ExpiresAt: cl.ExpiresAt(),
		}
		if err := s.Store.PutAccount(a); err != nil {
			return nil, err
		}
		s.Submit(func() { _ = s.refreshProvider(a) })
		s.emitAccounts()
		return &a, nil
	case store.ProviderCatpaw:
		p, err := webline.CatpawVerifier{Token: tok}.Verify(ctx)
		if err != nil {
			return nil, fmt.Errorf("token 验证失败：%v", err)
		}
		display := firstNonEmptyStr(strings.TrimSpace(name), p.Name, "妙手 "+shortUID(p.UserID))
		a := store.Account{
			ID: api.NewUUID(), Name: display, Provider: store.ProviderCatpaw,
			Token: mustSeal(s, tok), UID: p.UserID, Phone: maskPhoneView(p.Mobile),
			Source: "manual", Enabled: true, CreatedAt: store.NowISO(),
		}
		if err := s.Store.PutAccount(a); err != nil {
			return nil, err
		}
		s.Submit(func() { _ = s.refreshProvider(a) })
		s.emitAccounts()
		return &a, nil
	case store.ProviderLoomy:
		uid, _, nick, err := webline.VerifyLoomy(ctx, tok)
		if err != nil {
			return nil, fmt.Errorf("session 验证失败：%v", err)
		}
		display := firstNonEmptyStr(strings.TrimSpace(name), nick, "Loomy "+shortUID(uid))
		a := store.Account{
			ID: api.NewUUID(), Name: display, Provider: store.ProviderLoomy,
			Token: mustSeal(s, tok), UID: uid, Source: "manual", Enabled: true,
			CreatedAt: store.NowISO(),
			ExpiresAt: time.Now().AddDate(0, 0, 14).UTC().Format(time.RFC3339),
		}
		if err := s.Store.PutAccount(a); err != nil {
			return nil, err
		}
		s.Submit(func() { _ = s.refreshProvider(a) })
		s.emitAccounts()
		return &a, nil
	case store.ProviderRiver:
		cl := &webline.RiverClient{Session: webline.RiverSession{AccessToken: tok, RefreshToken: refreshToken}}
		bal, _, ns, err := cl.FetchBalance(ctx)
		if err != nil {
			return nil, fmt.Errorf("River 会话验证失败：%v", err)
		}
		display := firstNonEmptyStr(strings.TrimSpace(name), "River AI")
		a := store.Account{
			ID: api.NewUUID(), Name: display, Provider: store.ProviderRiver,
			Token: mustSeal(s, tok), RefreshToken: mustSeal(s, refreshToken),
			Source: "manual", Enabled: true, CreatedAt: store.NowISO(),
		}
		if ns != nil {
			a.Token = mustSeal(s, ns.AccessToken)
			a.RefreshToken = mustSeal(s, ns.RefreshToken)
			if ns.Cookie != "" {
				a.Cookie = mustSeal(s, ns.Cookie)
			}
			a.ExpiresAt = ns.ExpiresAt
			a.Meta = map[string]any{"workosClientId": ns.ClientID, "workosAuthBase": ns.AuthBase}
		}
		if err := s.Store.PutAccount(a); err != nil {
			return nil, err
		}
		a.Balance = &store.WalletSet{Total: int64(bal), Remaining: bal, Unit: "USD", Plan: "免费额度余额"}
		s.Submit(func() { _ = s.refreshProvider(a) })
		s.emitAccounts()
		return &a, nil
	}
	return nil, fmt.Errorf("不支持的产品线：%s", provider)
}

// ─── 小工具 ───

// newQoderMachineID 每账号固定随机 UUID（Cosy-MachineId）。
func newQoderMachineID() string { return api.NewUUID() }

// b64DecodeStd 宽容 base64（std/url、带/无 padding）。
func b64DecodeStd(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(s)
}
