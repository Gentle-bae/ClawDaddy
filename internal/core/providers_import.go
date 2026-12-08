package core

// ─── 多产品线：添加 / 本机导入（CreditDaddy localDetect + 各产品线 local 移植） ───
//
// 添加途径：
//   token 粘贴：autoclaw（探测 host）/ workbuddy（JWT 自证）/ minimax（profile 网络验证）/ trae（JWT 自证）
//   cookie 粘贴：doubao（detail 接口验证）
//   本机导入：autoclaw 桌面端 + 浏览器 localStorage + workbuddy 会话目录 + minimax auth.json + trae storage.json
//   自选目录：autoclaw.ScanDir（用户选任意 AutoClaw 数据目录）
//
// 凭据纪律：token 只在本机进程内流转；日志/报告不含任何凭据值；Meta 不存 token 明文。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"clawdaddy/internal/api"
	"clawdaddy/internal/autoclaw"
	"clawdaddy/internal/doubao"
	"clawdaddy/internal/localscan"
	"clawdaddy/internal/minimax"
	"clawdaddy/internal/store"
	"clawdaddy/internal/trae"
	"clawdaddy/internal/workbuddy"
)

// ─── token 粘贴添加（多 provider） ───

// AddTokenAccount 按 provider 验证并入库（token 粘贴线）。
func (s *Service) AddTokenAccount(provider, token, refreshToken, name string) (*store.Account, error) {
	tok := api.BareToken(token)
	if tok == "" {
		return nil, errors.New("token 不能为空")
	}
	ref := api.BareToken(refreshToken)
	switch provider {
	case store.ProviderAutoClaw, "":
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		res, aerr := s.AddAccount(ctx, AddAccountInput{Token: tok, RefreshToken: ref, Name: name})
		if aerr != nil {
			return nil, aerr
		}
		return &res.Account, nil
	case store.ProviderWorkBuddy, store.ProviderWorkBuddyIntl:
		return s.addWbToken(tok, ref, name)
	case store.ProviderMiniMax:
		return s.addMmToken(tok, ref, name)
	case store.ProviderTrae:
		return s.addTraeToken(tok, name)
	case store.ProviderQoder, store.ProviderQoderCN, store.ProviderMirasim,
		store.ProviderCatpaw, store.ProviderLoomy, store.ProviderRiver:
		return s.AddV3TokenAccount(provider, tok, ref, name)
	default:
		return nil, fmt.Errorf("不支持的产品线：%s", provider)
	}
}

// addWbToken WorkBuddy token 自证（JWT iss 归属 + 有效期）。
func (s *Service) addWbToken(tok, ref, name string) (*store.Account, error) {
	info := workbuddy.InspectToken(tok)
	if info.Provider == "" {
		return nil, errors.New("不是 WorkBuddy / CodeBuddy 的登录 token（JWT iss 不是 codebuddy/workbuddy 域）")
	}
	if info.ExpiresAt != "" {
		if t, err := time.Parse(time.RFC3339, info.ExpiresAt); err == nil && t.Before(time.Now()) {
			return nil, fmt.Errorf("该 token 已过期（%s），请重新获取", t.Local().Format("2006-01-02 15:04"))
		}
	}
	display := strings.TrimSpace(name)
	if display == "" {
		display = firstNonEmptyStr(info.Name, maskPhoneView(info.Phone))
	}
	if display == "" {
		display = "WorkBuddy " + shortUID(info.UID)
	}
	a := store.Account{
		ID:           api.NewUUID(),
		Name:         display,
		Provider:     info.Provider,
		Token:        mustSeal(s, tok),
		RefreshToken: mustSeal(s, ref),
		UID:          info.UID,
		Phone:        maskPhoneView(info.Phone),
		Nickname:     info.Name,
		Source:       "manual",
		Enabled:      true,
		CreatedAt:    store.NowISO(),
		ExpiresAt:    info.ExpiresAt,
		Meta:         map[string]any{"domain": info.Host},
	}
	if err := s.Store.PutAccount(a); err != nil {
		return nil, err
	}
	// 后台拉额度（不阻塞添加）
	s.Submit(func() { _ = s.refreshProvider(a) })
	s.Log("info", "ACCOUNT", fmt.Sprintf("WorkBuddy 账号已添加：%s（uid=%s %s）", display, info.UID, regionCNIntl(info.Provider)))
	s.emitAccounts()
	return &a, nil
}

func regionCNIntl(p string) string {
	if p == store.ProviderWorkBuddyIntl {
		return "国际版"
	}
	return "国内版"
}

// addMmToken MiniMax profile 网络验证。
func (s *Service) addMmToken(tok, ref, name string) (*store.Account, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	p, err := minimax.FetchProfile(ctx, tok)
	if err != nil {
		return nil, fmt.Errorf("token 验证失败：%v", err)
	}
	display := strings.TrimSpace(name)
	if display == "" {
		display = firstNonEmptyStr(p.Name, "MiniMax_"+shortUID(p.UserID))
	}
	a := store.Account{
		ID:           api.NewUUID(),
		Name:         display,
		Provider:     store.ProviderMiniMax,
		Token:        mustSeal(s, tok),
		RefreshToken: mustSeal(s, ref),
		UID:          p.UserID,
		Nickname:     p.Name,
		Email:        p.Email,
		Source:       "manual",
		Enabled:      true,
		CreatedAt:    store.NowISO(),
		Meta:         map[string]any{"capturedAt": store.NowISO()},
	}
	if err := s.Store.PutAccount(a); err != nil {
		return nil, err
	}
	s.Submit(func() { _ = s.refreshProvider(a) })
	s.Log("info", "ACCOUNT", fmt.Sprintf("MiniMax 账号已添加：%s（uid=%s）", display, p.UserID))
	s.emitAccounts()
	return &a, nil
}

// addTraeToken Trae JWT 自证（无网络）。
func (s *Service) addTraeToken(tok, name string) (*store.Account, error) {
	uid, err := trae.Verify(tok)
	if err != nil {
		return nil, err
	}
	display := strings.TrimSpace(name)
	if display == "" {
		display = "Trae " + shortUID(uid)
	}
	a := store.Account{
		ID:        api.NewUUID(),
		Name:      display,
		Provider:  store.ProviderTrae,
		Token:     mustSeal(s, tok),
		UID:       uid,
		Source:    "manual",
		Enabled:   true,
		CreatedAt: store.NowISO(),
	}
	if err := s.Store.PutAccount(a); err != nil {
		return nil, err
	}
	s.Submit(func() { _ = s.refreshProvider(a) })
	s.Log("info", "ACCOUNT", fmt.Sprintf("Trae 账号已添加：%s（uid=%s）", display, uid))
	s.emitAccounts()
	return &a, nil
}

// AddDoubaoAccount 豆包 cookie 粘贴添加（detail 接口验证）。
func (s *Service) AddDoubaoAccount(cookie, name string) (*store.Account, error) {
	cookie = strings.TrimSpace(cookie)
	if cookie == "" {
		return nil, errors.New("cookie 不能为空（网页登录 doubao.com 后 F12 复制请求头 Cookie）")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	st, err := doubao.FetchStatus(ctx, cookie, "")
	if err != nil {
		return nil, fmt.Errorf("会话验证失败：%v", err)
	}
	if !st.Auth {
		return nil, errors.New("cookie 无效或已过期（detail 返回未登录）")
	}
	sum := sha256.Sum256([]byte(cookie))
	uid := hex.EncodeToString(sum[:])[:12]
	display := strings.TrimSpace(name)
	if display == "" {
		display = "豆包 " + uid[:6]
	}
	a := store.Account{
		ID:        api.NewUUID(),
		Name:      display,
		Provider:  store.ProviderDoubao,
		Cookie:    mustSeal(s, cookie),
		UID:       uid,
		Source:    "cookie-paste",
		Enabled:   true,
		CreatedAt: store.NowISO(),
	}
	// 入库前先落一份额度读数
	ws := &store.WalletSet{Remaining: st.TotalAmount, Unit: "额度", Total: int64(st.TotalAmount)}
	if st.HasTask {
		ws.Parts = append(ws.Parts, map[string]any{"name": "每日签到", "total": st.Reward, "recurring": true})
		a.Balance = ws
		a.BalanceFetchedAt = store.NowISO()
	}
	if err := s.Store.PutAccount(a); err != nil {
		return nil, err
	}
	s.Log("info", "ACCOUNT", fmt.Sprintf("豆包账号已添加：%s（累计体验额度 %.0f）", display, st.TotalAmount))
	s.emitAccounts()
	return &a, nil
}

// ─── 本机导入（多 provider 汇总） ───

// candProvider 带产品线的候选。
type candProvider struct {
	Provider    string
	Token       string
	Refresh     string
	Cookie      string
	DeviceID    string
	Region      string // cn / intl（autoclaw 线）
	Name        string
	UID         string
	ExpiresAt   string
	Host        string // API 地址（WorkBuddy domain / AutoClaw host 等，入库写 Account.Host）
	SourcePath  string // 凭据来源文件/目录（入库写 Meta.sourcePath）
	SessionType string // current / history / browser（WorkBuddy 会话形态）
	Meta        map[string]any
	Detail      string
}

// dedupCands 候选去重（唯一实现）：provider+uid 优先，其次 provider+token/cookie。
// providers_import.importProviders 与 importscan.previewFromCands 共用（规范 §2.5 禁止两份逻辑）。
func dedupCands(cands []candProvider) []candProvider {
	seenUID := map[string]bool{}
	seenKey := map[string]bool{}
	var out []candProvider
	for _, c := range cands {
		if c.Provider == "" {
			continue
		}
		uidKey := c.Provider + "|" + c.UID
		if c.UID != "" && seenUID[uidKey] {
			continue
		}
		key := c.Provider + "|" + firstNonEmptyStr(c.Token, c.Cookie)
		if key != c.Provider+"|" && seenKey[key] {
			continue
		}
		if c.UID != "" {
			seenUID[uidKey] = true
		}
		seenKey[key] = true
		out = append(out, c)
	}
	return out
}

// ImportLocal 扫描本机全部产品线登录态并全部验证入库（预览式 API 之外的全量快捷路径）。
// 交互口径以 ScanLocalAll + ImportCandidates 为准（用户勾选后才导入）。
func (s *Service) ImportLocal() *ImportReport {
	return s.importProviders(nil)
}

// importProviders 汇总各产品线候选 → 去重 → 验证 → 入库。
// customAutoClaw 非空时不扫默认 AutoClaw 位置，改为扫自选目录。
func (s *Service) importProviders(customAutoClaw func(*ImportReport)) *ImportReport {
	rep := &ImportReport{}
	var cands []candProvider
	if customAutoClaw != nil {
		customAutoClaw(rep)
	} else {
		cands = append(cands, s.collectAutoClawDefault(rep)...)
	}
	cands = append(cands, s.collectBrowserCands(rep)...)
	cands = append(cands, s.collectWorkBuddyCands(rep)...)
	cands = append(cands, s.collectMiniMaxCands(rep)...)
	cands = append(cands, s.collectTraeCands(rep)...)
	cands = append(cands, s.collectV3Cands(rep)...)

	// 去重：provider+uid 优先（同账号多来源），其次 provider+token/cookie（公共实现）
	for _, c := range dedupCands(cands) {
		rep.Details = append(rep.Details, c.Detail)
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		name, err := s.verifyStoreCandidate(ctx, c)
		cancel()
		if err != nil {
			rep.Errors = append(rep.Errors, c.Detail+" → 验证失败："+err.Error())
			continue
		}
		rep.Found++
		rep.Imported = append(rep.Imported, name)
	}
	if rep.Found == 0 && len(rep.Errors) == 0 {
		rep.Errors = append(rep.Errors, "未在本机发现可用的登录态（各客户端与浏览器均未登录，或凭据不可读）")
	}
	s.emitAccounts()
	return rep
}

// verifyStoreCandidate 验证并入库一条候选（按 provider 分发）。
// 入口统一做元数据归一（sourcePath/sessionType/host 进 Meta），各线入库函数无需各自处理。
func (s *Service) verifyStoreCandidate(ctx context.Context, c candProvider) (string, error) {
	c = normalizeCandMeta(c)
	switch c.Provider {
	case store.ProviderAutoClaw:
		// 元数据（sourcePath 等）随候选落库（实测：AutoClaw 详情卡缺来源路径）
		return s.VerifyAndStoreMeta(ctx, c.Token, c.Refresh, c.DeviceID, "local-import", c.Meta)
	case store.ProviderWorkBuddy, store.ProviderWorkBuddyIntl:
		return s.storeWbSession(ctx, c)
	case store.ProviderMiniMax:
		return s.storeMmLocal(ctx, c)
	case store.ProviderTrae:
		return s.storeTraeLocal(c)
	case store.ProviderDoubao:
		return "", errors.New("豆包不支持自动导入（请用 cookie 粘贴）")
	}
	return s.verifyStoreV3(ctx, c)
}

// storeWbSession WorkBuddy 会话入库（本地 JWT 自证；同 uid 原位更新）。
// 合并保护（实测 BUG-A 修复，规范 §2.1-c/d）：
//  1. 过期候选（expiresAt < now）绝不覆盖账号库凭据——无论账号库当前更旧、相等还是零值；
//     也绝不拿过期会话的 refresh_token 去刷新（refresh 单次轮换，可能顶掉服务器/客户端
//     正在使用的凭据链，实测 2026-12-08 15:58 的 401 风暴即源于此）。
//  2. 仅当"候选未过期且严格比账号库新"（expiresAt 更晚；账号库无到期信息视作更旧）才覆盖。
//  3. 覆盖（=登录成功/拿到更新凭据）时必须 Enabled=true + LastResult=renewed +
//     emitAccounts（实测 BUG-B：登录成功后要手动启用、界面要重开才刷新）。
//  4. 保留凭据时只补元数据与日志，不动 LastResult、不报「凭据已更新」。
func (s *Service) storeWbSession(ctx context.Context, c candProvider) (string, error) {
	c = normalizeCandMeta(c) // 浏览器登录等直调路径也统一落元数据
	info := workbuddy.InspectToken(c.Token)
	if info.Provider == "" {
		return "", errors.New("不是 WorkBuddy/CodeBuddy token")
	}
	expires := firstNonEmptyStr(c.ExpiresAt, info.ExpiresAt)
	candTime := parseISOTime(expires)
	candExpired := !candTime.IsZero() && candTime.Before(time.Now())
	if existing, ok := s.Store.FindAccountByProviderUID(c.Provider, c.UID); ok {
		existingTime := parseISOTime(existing.ExpiresAt)
		overwrite := !candExpired && (existingTime.IsZero() || candTime.After(existingTime))
		_ = s.Store.WithAccounts(func(list []store.Account) []store.Account {
			for i := range list {
				if list[i].ID != existing.ID {
					continue
				}
				list[i].Meta = mergeMeta(list[i].Meta, c.Meta)
				if overwrite {
					// 候选未过期且更严格地更新 → 覆盖凭据并复启用（登录成功闭环）
					list[i].Token = mustSeal(s, c.Token)
					if c.Refresh != "" {
						list[i].RefreshToken = mustSeal(s, c.Refresh)
					}
					list[i].ExpiresAt = expires
					if c.Host != "" {
						list[i].Host = c.Host
					}
					list[i].Enabled = true
					list[i].LastResult = &store.Result{Status: "renewed", Message: "登录态已从本机更新（凭据自证有效且未过期）", At: store.NowISO()}
				}
			}
			return list
		})
		if overwrite {
			s.Log("info", "IMPORT", fmt.Sprintf("WorkBuddy 凭据已更新（账号已复启用）：%s（%s）", existing.Name, c.Detail))
			// 更新后补一次额度拉取（实测 BUG-E：登录成功/更新后卡片不再停留「额度未知」）
			s.Submit(func() { _ = s.refreshProvider(existing) })
		} else {
			s.Log("info", "IMPORT", fmt.Sprintf("WorkBuddy 会话未覆盖凭据（保留账号库现状）：%s（%s）", existing.Name, c.Detail))
		}
		s.emitAccounts()
		return existing.Name, nil
	}
	// 新账号：过期候选一律按 needs_relogin 停用入库；绝不自动 refresh——
	// refresh token 单次轮换，拿历史会话旧 token 刷新即使成功也会顶掉正在使用的链。
	cls := VerifyClass("")
	if candExpired {
		cls = ClassNeedsRelogin
		s.Log("warn", "IMPORT", fmt.Sprintf("WorkBuddy 候选已过期：按「需重新登录」停用入库，不自动刷新（%s）", c.Detail))
	}
	enabled := cls == ""
	name := firstNonEmptyStr(c.Name, info.Name, maskPhoneView(metaAnyStr(c.Meta, "phone")))
	if name == "" {
		name = "WorkBuddy " + shortUID(c.UID)
	}
	if !enabled && !strings.Contains(name, "（") {
		name = name + "（需重新登录）"
	}
	a := store.Account{
		ID:           api.NewUUID(),
		Name:         name,
		Provider:     c.Provider,
		Token:        mustSeal(s, c.Token),
		RefreshToken: mustSeal(s, c.Refresh),
		UID:          c.UID,
		Phone:        maskPhoneView(metaAnyStr(c.Meta, "phone")),
		Nickname:     info.Name,
		Host:         c.Host,
		Source:       "local-import",
		Enabled:      enabled,
		CreatedAt:    store.NowISO(),
		ExpiresAt:    expires,
		Meta:         c.Meta,
	}
	if cls != "" {
		a.LastResult = &store.Result{Status: string(cls), Message: "导入时校验未通过（" + cls.UserHint() + "）", At: store.NowISO()}
	}
	if err := s.Store.PutAccount(a); err != nil {
		return "", err
	}
	if enabled {
		s.Submit(func() { _ = s.refreshProvider(a) })
		s.Log("info", "IMPORT", fmt.Sprintf("WorkBuddy 新账号已导入：%s（%s）", name, c.Detail))
	} else {
		s.Log("warn", "IMPORT", fmt.Sprintf("WorkBuddy 候选已入库为「需重新登录」（不参与自动签到）：%s（%s）", name, c.Detail))
	}
	s.emitAccounts()
	return name, nil
}

// parseISOTime 宽松解析 ISO/毫秒时间；失败返回零值。
func parseISOTime(s string) time.Time {
	if strings.TrimSpace(s) == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t
	}
	// WorkBuddy auth.expiresAt 毫秒时间戳形态
	var ms int64
	if _, err := fmt.Sscanf(s, "%d", &ms); err == nil && ms > 1e12 {
		return time.UnixMilli(ms)
	}
	return time.Time{}
}

// normalizeCandMeta 元数据归一：SourcePath/SessionType/Host 统一写入 Meta
// （规范 §2.3：入库写 Account.Host / Meta；详情卡展示来源路径）。
func normalizeCandMeta(c candProvider) candProvider {
	if c.Meta == nil {
		c.Meta = map[string]any{}
	}
	setIfEmpty := func(key, val string) {
		if val == "" {
			return
		}
		if _, ok := c.Meta[key]; !ok {
			c.Meta[key] = val
		}
	}
	setIfEmpty("sourcePath", c.SourcePath)
	setIfEmpty("sessionType", c.SessionType)
	setIfEmpty("host", c.Host)
	return c
}

func metaAnyStr(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}

func mergeMeta(base, add map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range add {
		out[k] = v
	}
	return out
}

// storeMmLocal MiniMax 本机凭据入库（profile 网络验证）。
func (s *Service) storeMmLocal(ctx context.Context, c candProvider) (string, error) {
	p, err := minimax.FetchProfile(ctx, c.Token)
	if err != nil {
		return "", fmt.Errorf("profile 验证失败：%v", err)
	}
	uid := firstNonEmptyStr(c.UID, p.UserID)
	if existing, ok := s.Store.FindAccountByProviderUID(store.ProviderMiniMax, uid); ok {
		_ = s.Store.WithAccounts(func(list []store.Account) []store.Account {
			for i := range list {
				if list[i].ID == existing.ID {
					list[i].Token = mustSeal(s, c.Token)
					if c.Refresh != "" {
						list[i].RefreshToken = mustSeal(s, c.Refresh)
					}
					list[i].ExpiresAt = c.ExpiresAt
					list[i].LastResult = &store.Result{Status: "renewed", Message: "登录态已从本机更新", At: store.NowISO()}
				}
			}
			return list
		})
		s.Log("info", "IMPORT", fmt.Sprintf("MiniMax 凭据已更新：%s（%s）", existing.Name, c.Detail))
		return existing.Name, nil
	}
	name := firstNonEmptyStr(c.Name, p.Name, "MiniMax_"+shortUID(uid))
	a := store.Account{
		ID:        api.NewUUID(),
		Name:      name,
		Provider:  store.ProviderMiniMax,
		Token:     mustSeal(s, c.Token),
		UID:       uid,
		Nickname:  p.Name,
		Email:     p.Email,
		Source:    "local-import",
		Enabled:   true,
		CreatedAt: store.NowISO(),
		ExpiresAt: c.ExpiresAt,
		Meta:      c.Meta,
	}
	if err := s.Store.PutAccount(a); err != nil {
		return "", err
	}
	s.Submit(func() { _ = s.refreshProvider(a) })
	s.Log("info", "IMPORT", fmt.Sprintf("MiniMax 新账号已导入：%s（%s）", name, c.Detail))
	return name, nil
}

// storeTraeLocal Trae 本机凭据入库（JWT 自证，无网络）。
func (s *Service) storeTraeLocal(c candProvider) (string, error) {
	uid, err := trae.Verify(c.Token)
	if err != nil {
		return "", err
	}
	if uid == "" {
		uid = c.UID
	}
	if existing, ok := s.Store.FindAccountByProviderUID(store.ProviderTrae, uid); ok {
		_ = s.Store.WithAccounts(func(list []store.Account) []store.Account {
			for i := range list {
				if list[i].ID == existing.ID {
					list[i].Token = mustSeal(s, c.Token)
					list[i].ExpiresAt = c.ExpiresAt
					list[i].Meta = mergeMeta(list[i].Meta, c.Meta)
					list[i].LastResult = &store.Result{Status: "renewed", Message: "登录态已从本机更新", At: store.NowISO()}
				}
			}
			return list
		})
		s.Log("info", "IMPORT", fmt.Sprintf("Trae 凭据已更新：%s（%s）", existing.Name, c.Detail))
		return existing.Name, nil
	}
	name := firstNonEmptyStr(c.Name, "Trae "+shortUID(uid))
	a := store.Account{
		ID:        api.NewUUID(),
		Name:      name,
		Provider:  store.ProviderTrae,
		Token:     mustSeal(s, c.Token),
		UID:       uid,
		Source:    "local-import",
		Enabled:   true,
		CreatedAt: store.NowISO(),
		ExpiresAt: c.ExpiresAt,
		Meta:      c.Meta,
	}
	if err := s.Store.PutAccount(a); err != nil {
		return "", err
	}
	s.Submit(func() { _ = s.refreshProvider(a) })
	s.Log("info", "IMPORT", fmt.Sprintf("Trae 新账号已导入：%s（%s）", name, c.Detail))
	return name, nil
}

// ─── 各来源收集 ───

// collectAutoClawDefault 默认位置 AutoClaw（桌面端重定向感知）。
func (s *Service) collectAutoClawDefault(rep *ImportReport) []candProvider {
	var out []candProvider
	acRep := autoclaw.Scan(nil)
	out = append(out, s.collectAutoClaw(rep, acRep)...)
	return out
}

// collectAutoClaw AutoClaw 扫描报告 → 候选。
func (s *Service) collectAutoClaw(rep *ImportReport, acRep *autoclaw.ScanReport) []candProvider {
	var out []candProvider
	if acRep == nil {
		return out
	}
	if acRep.Redirected {
		rep.Notes = append(rep.Notes, "已处理 data-location.json 重定向（真实数据目录："+acRep.UserData+"）")
	}
	rep.Sources = append(rep.Sources, "AutoClaw："+acRep.UserData+"（布局 "+acRep.Layout+"）")
	for _, n := range acRep.Notes {
		rep.Notes = append(rep.Notes, "桌面端："+n)
	}
	for _, c := range acRep.Credentials {
		if c.AccessToken == "" {
			continue
		}
		out = append(out, candProvider{
			Provider:   store.ProviderAutoClaw,
			Token:      c.AccessToken,
			Refresh:    c.RefreshToken,
			DeviceID:   c.DeviceID,
			Name:       c.Name,
			UID:        c.UserID,
			SourcePath: acRep.UserData, // 详情卡「来源路径」（实测 BUG：AutoClaw 未落库）
			Detail:     "AutoClaw：" + firstNonEmptyStr(c.Name, c.UserID) + "（" + c.Detail + "）",
		})
	}
	return out
}

// collectBrowserCands 浏览器 localStorage（AutoClaw 网页端）。
func (s *Service) collectBrowserCands(rep *ImportReport) []candProvider {
	var out []candProvider
	hits, bRep := localscan.Collect(nil)
	if bRep != nil {
		for _, p := range bRep.ProfilesScanned {
			rep.Sources = append(rep.Sources, "浏览器："+p)
		}
		if bRep.FilesSkipped > 0 {
			rep.Notes = append(rep.Notes, fmt.Sprintf("浏览器扫描：%d 个文件被运行时锁跳过（不影响结果）", bRep.FilesSkipped))
		}
	}
	for _, h := range hits {
		if h.Token == "" {
			continue
		}
		out = append(out, candProvider{
			Provider: store.ProviderAutoClaw,
			Token:    api.BareToken(h.Token),
			Refresh:  api.BareToken(h.RefreshToken),
			DeviceID: h.DeviceID,
			Detail:   "浏览器：" + h.Browser + " · " + h.Profile + suffixOrigin(h.Origin),
		})
	}
	return out
}

// collectWorkBuddyCands WorkBuddy 会话目录（复用 wbSessionsToCands 唯一实现）。
func (s *Service) collectWorkBuddyCands(rep *ImportReport) []candProvider {
	clientPath := workbuddy.ClientPath(s.Store.GetSettings().WbClientPath)
	sessions, dir, errs := workbuddy.ReadSessions("", clientPath)
	for _, e := range errs {
		rep.Notes = append(rep.Notes, "WorkBuddy："+e)
	}
	rep.Sources = append(rep.Sources, "WorkBuddy："+dir)
	return s.wbSessionsToCands(sessions)
}

func boolSuffix(b bool, whenTrue, whenFalse string) string {
	if b {
		return "，" + whenTrue
	}
	return "，" + whenFalse
}

// collectMiniMaxCands MiniMax auth.json。
func (s *Service) collectMiniMaxCands(rep *ImportReport) []candProvider {
	var out []candProvider
	rec, err := minimax.ReadLocal()
	rep.Sources = append(rep.Sources, "MiniMax："+minimax.AuthPath())
	if err != nil {
		rep.Notes = append(rep.Notes, "MiniMax："+err.Error())
		return out
	}
	out = append(out, candProvider{
		Provider:  store.ProviderMiniMax,
		Token:     rec.AccessToken,
		Refresh:   rec.RefreshToken,
		UID:       rec.Subject,
		ExpiresAt: rec.ExpiresAt,
		Meta:      map[string]any{"clientId": rec.ClientID, "authRecordKey": rec.RecordKey, "capturedAt": store.NowISO()},
		Detail:    "MiniMax：本机客户端当前登录（auth.json）",
	})
	return out
}

// collectTraeCands Trae storage.json。
func (s *Service) collectTraeCands(rep *ImportReport) []candProvider {
	var out []candProvider
	live, err := trae.ReadLive("")
	rep.Sources = append(rep.Sources, "Trae："+firstNonEmptyStr(liveDataDir(live), "（未找到 Trae 数据目录）"))
	if err != nil {
		rep.Notes = append(rep.Notes, "Trae："+err.Error())
		return out
	}
	meta := map[string]any{"capturedAt": store.NowISO()}
	if live.DeviceID != "" {
		meta["deviceId"] = live.DeviceID
	}
	if live.IsIntl {
		meta["isIntl"] = "true"
	}
	out = append(out, candProvider{
		Provider:  store.ProviderTrae,
		Token:     live.Token,
		UID:       live.UID,
		Name:      live.Name,
		ExpiresAt: live.ExpiresAt,
		Meta:      meta,
		Detail:    "Trae：本机客户端当前登录（storage.json" + intlSuffix(live.IsIntl) + "）",
	})
	return out
}

func intlSuffix(isIntl bool) string {
	if isIntl {
		return "，国际版（签到/额度不可用）"
	}
	return ""
}

func liveDataDir(live *trae.LiveAuth) string {
	if live == nil {
		return ""
	}
	return live.DataDir
}
