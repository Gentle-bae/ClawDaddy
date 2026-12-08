package core

// ─── importscan 的辅助函数（目录/文件 → 候选） ───

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"clawdaddy/internal/autoclaw"
	"clawdaddy/internal/minimax"
	"clawdaddy/internal/store"
	"clawdaddy/internal/trae"
	"clawdaddy/internal/workbuddy"
)

// readJSONFileStruct 读取并解析 JSON 文件到结构体（与 v3 的 map 版 readJSONFile 区分）。
func readJSONFileStruct(path string, v any) bool {
	data, err := os.ReadFile(path)
	if err != nil || len(data) > 8<<20 {
		return false
	}
	return json.Unmarshal(data, v) == nil
}

// wbSessionsToCands WorkBuddy 会话 → 候选（唯一实现；collectWorkBuddyCands 复用本函数）。
// Host/SourcePath/SessionType 全部落到候选，入库写进账号记录（规范 §2.3 元数据）。
func (s *Service) wbSessionsToCands(sessions []*workbuddy.SessionAccount) []candProvider {
	var out []candProvider
	for _, sess := range sessions {
		tpl := map[string]any{}
		if sess.Session != nil {
			tpl = sess.Session
		}
		meta := map[string]any{
			"domain":        sess.Domain,
			"enterpriseId":  sess.EnterpriseID,
			"phone":         sess.Phone,
			"sessionDetail": sess.Detail,
			"wbSession":     tpl,
		}
		if sess.Domain == "" {
			delete(meta, "domain")
		}
		if sess.EnterpriseID == "" {
			delete(meta, "enterpriseId")
		}
		if sess.Phone == "" {
			delete(meta, "phone")
		}
		if sess.File != "" {
			meta["sourcePath"] = sess.File
		}
		meta["sessionType"] = map[bool]string{true: "current", false: "history"}[sess.Current]
		label := regionCNIntl(sess.Provider)
		out = append(out, candProvider{
			Provider:    sess.Provider,
			Token:       sess.Token,
			Refresh:     sess.RefreshToken,
			UID:         sess.UID,
			Name:        sess.Name,
			ExpiresAt:   sess.ExpiresAt,
			Host:        sess.Domain,
			SourcePath:  sess.File,
			SessionType: map[bool]string{true: "current", false: "history"}[sess.Current],
			Meta:        meta,
			Detail:      "WorkBuddy(" + label + ")：" + sess.Name + "（" + sess.Detail + (boolSuffix(sess.Current, "当前登录", "历史会话")) + "）",
		})
	}
	return out
}

// candFromWbInfo 单个 .info 会话文件 → 候选（读其父目录并按文件过滤）。
func (s *Service) candFromWbInfo(path string, rep *ImportReport) []candProvider {
	clientPath := workbuddy.ClientPath(s.Store.GetSettings().WbClientPath)
	sessions, _, errs := workbuddy.ReadSessions(filepath.Dir(path), clientPath)
	for _, e := range errs {
		rep.Notes = append(rep.Notes, "WorkBuddy："+e)
	}
	var hit []*workbuddy.SessionAccount
	for _, sess := range sessions {
		if sess.File == path || filepath.Base(sess.File) == filepath.Base(path) {
			hit = append(hit, sess)
		}
	}
	if len(hit) == 0 {
		return nil
	}
	return s.wbSessionsToCands(hit)
}

// minimaxCandFromPath 从目录或 auth.json 文件读 MiniMax 客户端凭据。
// 返回 (候选, true) 表示命中 records；否则 false（调用方走其他解析）。
func minimaxCandFromPath(path string, rep *ImportReport) (candProvider, bool) {
	authFile := path
	if st, err := os.Stat(path); err == nil && st.IsDir() {
		authFile = filepath.Join(path, "auth.json")
		if _, err := os.Stat(authFile); err != nil {
			// 允许选到 ~/.minimax 这类父目录：往下找 auth/prod/**/mcode-public/auth.json
			found := findAuthJSON(path, 4)
			if found == "" {
				return candProvider{}, false
			}
			authFile = found
		}
	}
	rec, err := minimax.ReadRecordFile(authFile)
	if err != nil {
		rep.Notes = append(rep.Notes, "MiniMax："+err.Error())
		return candProvider{}, false
	}
	rep.Sources = append(rep.Sources, "MiniMax（自选）："+authFile)
	return candProvider{
		Provider:  store.ProviderMiniMax,
		Token:     rec.AccessToken,
		Refresh:   rec.RefreshToken,
		UID:       rec.Subject,
		ExpiresAt: rec.ExpiresAt,
		Meta:      map[string]any{"clientId": rec.ClientID, "authRecordKey": rec.RecordKey, "capturedAt": store.NowISO()},
		Detail:    "MiniMax：客户端凭据（" + filepath.Base(authFile) + "）",
	}, true
}

// findAuthJSON 限深查找 auth.json（跳过大目录）。
func findAuthJSON(root string, maxDepth int) string {
	var found string
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || found != "" {
			return filepath.SkipAll
		}
		if d.IsDir() {
			if p != root && (heavyDirNames[strings.ToLower(d.Name())] || strings.Count(strings.TrimPrefix(p, root), string(filepath.Separator)) >= maxDepth) {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() == "auth.json" {
			found = p
			return filepath.SkipAll
		}
		return nil
	})
	return found
}

// traeLiveCand Trae LiveAuth → 候选。
func traeLiveCand(live *trae.LiveAuth) candProvider {
	meta := map[string]any{"capturedAt": store.NowISO()}
	if live.DeviceID != "" {
		meta["deviceId"] = live.DeviceID
	}
	if live.IsIntl {
		meta["isIntl"] = "true"
	}
	return candProvider{
		Provider:  store.ProviderTrae,
		Token:     live.Token,
		UID:       live.UID,
		Name:      live.Name,
		ExpiresAt: live.ExpiresAt,
		Meta:      meta,
		Detail:    "Trae：本机客户端当前登录（storage.json" + intlSuffix(live.IsIntl) + "）",
	}
}

// scanAccountDirCand 单个账号目录（含若干 .enc）→ AutoClaw 候选（动态发现）。
func scanAccountDirCand(acctDir string, rep *ImportReport) *candProvider {
	up := scanUp()
	creds, notes := autoclaw.ScanAccountDirAny(acctDir, acctDir, up)
	for _, n := range notes {
		rep.Notes = append(rep.Notes, "AutoClaw："+n)
	}
	if creds == nil {
		return nil
	}
	c := &candProvider{
		Provider: store.ProviderAutoClaw,
		Token:    creds.AccessToken,
		Refresh:  creds.RefreshToken,
		DeviceID: creds.DeviceID,
		Name:     creds.Name,
		UID:      creds.UserID,
		Region:   creds.Region,
		Detail:   "AutoClaw：" + firstNonEmptyStr(creds.Name, creds.UserID) + "（" + creds.Detail + "）",
	}
	if c.Token == "" {
		return nil // 无凭据（纯 profile）时全盘扫描线已另行呈现
	}
	return c
}
