package core

// ─── AutoClaw 本机登录态导入（v2：双来源 + 白名单 + DPAPI + 去重） ───
//
// v1 失败的三个根因，本版逐条修复：
//   1. 目录找错：AutoClaw 2.x 的 userData 在 %APPDATA%\AutoClaw-official，且
//      data-location.json 可把真实数据重定向到任意盘（如 D:\Apps\AutoClawData）。
//      → internal/autoclaw.Locate 处理重定向。
//   2. 解不开密文：凭据是 Electron safeStorage（裸 "v10" + DPAPI blob），v1 只做
//      明文 JWT 正则永远匹配不到。→ internal/autoclaw.DecryptSafeStorageBlob。
//   3. 全量扫描不可行：accounts/<key>/runtime 上万条目，白名单精确读取才是正确口径。
//      → internal/autoclaw.Scan 只碰 *.enc + 明文 profile。
//
// 第二来源（浏览器）：AutoClaw 网页端把 token 写在浏览器 localStorage（Chromium
// LevelDB，明文）→ internal/localscan 多浏览器多 profile 扫描。
//
// 只读纪律：绝不写 AutoClaw 客户端文件；token 只在本机进程内流转，日志/报告全脱敏。

import (
	"clawdaddy/internal/api"
	"clawdaddy/internal/autoclaw"
	"clawdaddy/internal/store"
	"context"
	"fmt"
	"strings"
)

func sprintf(format string, args ...any) string { return fmt.Sprintf(format, args...) }

// ImportReport 导入结果报告（不含任何凭据值）。
type ImportReport struct {
	Sources  []string `json:"sources"`  // 扫描过的来源位置
	Details  []string `json:"details"`  // 每条候选的来源明细（脱敏）
	Found    int      `json:"found"`    // 新增/更新的账号数
	Imported []string `json:"imported"` // 账号名列表
	Errors   []string `json:"errors"`   // 失败原因（脱敏）
	Notes    []string `json:"notes"`    // 诊断信息（重定向、锁文件等）
}

// findAccountByUID 按 UID 查重（AutoClaw 线）。
func (s *Service) findAccountByUID(uid string) (store.Account, bool) {
	return s.Store.FindAccountByUID(uid)
}

func suffixOrigin(origin string) string {
	if origin == "" {
		return ""
	}
	return "（" + origin + "）"
}

func firstNonEmptyStr(vs ...string) string {
	for _, v := range vs {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// VerifyAndStore 验证 AutoClaw token 并入库（浏览器登录捕获与本机导入共用）。
// 返回账号显示名。按 UID 查重：已有同 UID 账号 → 原位更新凭据（不重复建卡）。
// 原位更新同时必须复启用 + emitAccounts（实测 BUG-B：被 markNeedsRelogin 的账号
// 重新登录后要自动回到可用状态，且界面立刻可见）。
func (s *Service) VerifyAndStore(ctx context.Context, token, refreshToken, deviceID, source string) (string, error) {
	return s.VerifyAndStoreMeta(ctx, token, refreshToken, deviceID, source, nil)
}

// VerifyAndStoreMeta 同 VerifyAndStore，额外把来源元数据（sourcePath/sessionType 等）落库。
func (s *Service) VerifyAndStoreMeta(ctx context.Context, token, refreshToken, deviceID, source string, meta map[string]any) (string, error) {
	tok := api.BareToken(token)
	if tok == "" {
		return "", errEmpty("token")
	}
	refresh := api.BareToken(refreshToken)
	// 设备身份优先级：JWT claim（服务端按它对账设备）→ 来源提供 → 新派生
	if d := autoclaw.DeviceIDOfToken(refresh); d != "" {
		deviceID = d
	} else if d := autoclaw.DeviceIDOfToken(tok); d != "" {
		deviceID = d
	} else if deviceID == "" {
		deviceID = autoclaw.NewDeviceID()
	}
	// region 判定 → host 顺序（对侧域必 401，自家域在前）
	region := autoclaw.RegionOfToken(refresh)
	if region == "" {
		region = autoclaw.RegionOfToken(tok)
	}
	host, accel, err := s.detectHostForRegion(ctx, tok, deviceID, region)
	if err != nil {
		return "", err
	}
	c := api.NewClient(tok, refresh, deviceID, host, accel)
	profile, env, err := c.Profile(ctx)
	if err != nil {
		return "", errWrap("探测身份失败", err)
	}
	if !env.OK() {
		return "", errFmt("token 验证失败（code=%d %s）", env.Code, env.Msg)
	}
	uid := profile.UserID
	if uid == "" {
		uid = autoclaw.UserIDOfToken(tok)
	}
	name := strings.TrimSpace(profile.Nickname)
	if name == "" {
		name = maskPhoneView(profile.Phone)
	}
	if name == "" {
		name = autoclaw.RegionOfTokenLabel(region) + "账号 " + shortUID(uid)
	}

	// 入库（按 UID 查重原位更新）
	now := store.NowISO()
	if existing, ok := s.findAccountByUID(uid); ok {
		_ = s.Store.WithAccounts(func(list []store.Account) []store.Account {
			for i := range list {
				if list[i].ID == existing.ID {
					list[i].Token = mustSeal(s, tok)
					if refresh != "" {
						list[i].RefreshToken = mustSeal(s, refresh)
					}
					list[i].DeviceID = deviceID
					list[i].Host = host
					list[i].Accel = accel
					list[i].Region = region
					if len(meta) > 0 {
						list[i].Meta = mergeMeta(list[i].Meta, meta)
					}
					if source == "browser" {
						list[i].Source = "browser"
					}
					// 验证通过 → 复启用（BUG-B：markNeedsRelogin 后重新登录/导入的闭环）
					list[i].Enabled = true
					list[i].LastResult = &store.Result{Status: "renewed", Message: "登录态已从本机更新（凭据验证通过）", At: now}
				}
			}
			return list
		})
		s.Log("info", "IMPORT", "账号凭据已更新（账号已复启用）："+existing.Name+"（来源 "+source+"）")
		// 补一次额度拉取：登录成功后首屏即有读数（实测 BUG-E）
		if id := existing.ID; id != "" {
			s.Submit(func() { _ = s.RefreshAccount(id) })
		}
		s.emitAccounts()
		return existing.Name, nil
	}
	a := store.Account{
		ID:           api.NewUUID(),
		Name:         name,
		Token:        mustSeal(s, tok),
		RefreshToken: mustSeal(s, refresh),
		UID:          uid,
		Phone:        profile.Phone,
		Nickname:     profile.Nickname,
		Email:        profile.Email,
		Host:         host,
		Accel:        accel,
		DeviceID:     deviceID,
		Region:       region,
		Source:       source,
		Enabled:      true,
		CreatedAt:    now,
		Meta:         meta,
	}
	s.hydrateAccount(ctx, &a, c)
	if err := s.Store.PutAccount(a); err != nil {
		return "", err
	}
	s.Log("info", "IMPORT", "新账号已导入："+name+"（来源 "+source+"，区域 "+regionLabel(region)+"）")
	s.emitAccounts()
	return name, nil
}

// detectHostForRegion 按区域排 host 候选并探测。
func (s *Service) detectHostForRegion(ctx context.Context, tok, deviceID, region string) (string, string, error) {
	cn := []string{api.HostCNPrimary, api.HostCNAccel}
	in := []string{api.HostIntl, api.HostCNPrimary, api.HostCNAccel}
	if override := s.Store.GetSettings().HostOverride; override != "" {
		in = append([]string{override}, in...)
	}
	order := cn
	if region == "intl" {
		order = in
	} else if region == "" {
		order = append(append([]string{}, in...), cn...)
	}
	if h, _, err := api.DetectHost(ctx, tok, deviceID, order...); err == nil {
		accel := api.HostCNAccel
		if strings.Contains(h, "acceleration") {
			accel = h
		}
		return h, accel, nil
	}
	return "", "", errConst("token 在所有已知服务上均验证失败")
}

func shortUID(uid string) string {
	if len(uid) > 6 {
		return uid[len(uid)-6:]
	}
	return uid
}

func regionLabel(region string) string {
	if region == "cn" {
		return "国内版"
	}
	if region == "intl" {
		return "国际版"
	}
	return "未知区域"
}

// maskPhoneView 手机号掩码（展示用，绝不原样外显）。
func maskPhoneView(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if strings.Contains(p, "*") {
		return p
	}
	if len(p) >= 7 {
		return p[:3] + "****" + p[len(p)-4:]
	}
	return "****"
}

// ─── 小工具（errors 组装；避免各处重复 import） ───

func errEmpty(what string) error { return errFmt("%s 不能为空", what) }
func errConst(msg string) error  { return &staticErr{msg} }
func errWrap(prefix string, err error) error {
	return &staticErr{prefix + "：" + err.Error()}
}
func errFmt(format string, args ...any) error {
	return &staticErr{fmt.Sprintf(format, args...)}
}

type staticErr struct{ msg string }

func (e *staticErr) Error() string { return e.msg }
