package core

// ─── 本机导入 v3：先扫描预览 → 用户勾选 → 只导入所选 ───
//
// 用户实测反馈（必须满足的交互）：
//   1. 点"本机导入" → 选择目录/文件 → 只匹配那一个位置 → 预览候选 → 勾选 → 导入。
//      绝不允许"选了 AutoClaw 目录却把浏览器/WorkBuddy/MiniMax 全导进去"。
//   2. 验证失败的候选（网络原因/令牌过期）也要入库并标记"未验证/已过期"，
//      让用户看得到、可重试；不能再悄悄丢弃。
//
// 性能纪律（延续白名单口径）：
//   - 目录模式只跑"路径/内容特征命中"的产品线收集器；
//   - 兜底的通用扫描限深 4 层、限 4000 个文件、跳过 runtime/node_modules/Cache 等大目录；
//   - 预览项不含任何凭据（token/cookie 留在服务端缓存，TTL 15 分钟）。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"clawdaddy/internal/api"
	"clawdaddy/internal/autoclaw"
	"clawdaddy/internal/localscan"
	"clawdaddy/internal/store"
	"clawdaddy/internal/trae"
	"clawdaddy/internal/workbuddy"
)

// ─── 预览视图（脱敏） ───

// CandPreviewItem 预览列表的一项（不含凭据值）。
type CandPreviewItem struct {
	ID          int    `json:"id"`               // 本次扫描内序号（import_candidates 用）
	Provider    string `json:"provider"`         // 产品线 ID
	Label       string `json:"label"`            // 显示名
	Detail      string `json:"detail"`           // 来源位置描述
	Region      string `json:"region,omitempty"` // cn / intl（autoclaw 线）
	HasToken    bool   `json:"has_token"`
	HasRefresh  bool   `json:"has_refresh"`
	IsCookie    bool   `json:"is_cookie"`
	ExpiresAt   string `json:"expires_at,omitempty"`
	Expired     bool   `json:"expired,omitempty"`      // 凭据已过期（默认不勾选，导入后为需重登）
	SessionType string `json:"session_type,omitempty"` // current / history / browser
	SourcePath  string `json:"source_path,omitempty"`  // 来源文件（脱敏展示）
	Existing    string `json:"existing,omitempty"`     // 账号库已有同名账号（将原位更新）
}

// ScanPreview 一次扫描的完整预览。
type ScanPreview struct {
	ScanID  string            `json:"scan_id"`
	Mode    string            `json:"mode"`            // all / dir / file
	Scope   string            `json:"scope,omitempty"` // 用户选择的目录或文件
	Kinds   []string          `json:"kinds,omitempty"` // dir/file 模式识别到的产品线
	Items   []CandPreviewItem `json:"items"`
	Sources []string          `json:"sources,omitempty"`
	Notes   []string          `json:"notes,omitempty"`
	Found   int               `json:"found"` // 候选数
}

// ─── 扫描结果缓存（凭据不落盘、不外发） ───

type scanBundle struct {
	id    string
	at    time.Time
	cands []candProvider
	mode  string
	scope string
}

var (
	scanMu      sync.Mutex
	lastScan    *scanBundle
	scanTTL     = 15 * time.Minute
	scanCounter int
)

// scanUpOverride 扫描解密器覆盖（测试环境注入假 DPAPI；生产恒为 nil → 系统 DPAPI）。
var scanUpOverride autoclaw.Unprotector

func scanUp() autoclaw.Unprotector { return scanUpOverride }

func newScanID() string {
	scanCounter++
	return fmt.Sprintf("s%d-%d", time.Now().Unix(), scanCounter)
}

func cacheScan(mode, scope string, cands []candProvider) string {
	b := &scanBundle{id: newScanID(), at: time.Now(), cands: cands, mode: mode, scope: scope}
	scanMu.Lock()
	lastScan = b
	scanMu.Unlock()
	return b.id
}

func takeScan(scanID string) *scanBundle {
	scanMu.Lock()
	defer scanMu.Unlock()
	if lastScan == nil || time.Since(lastScan.at) > scanTTL {
		return nil
	}
	if lastScan.id != scanID {
		return nil
	}
	return lastScan
}

// ─── 预览组装 ───

// previewFromCands 把候选转成脱敏预览并缓存完整凭据。
func (s *Service) previewFromCands(mode, scope string, cands []candProvider, sources, notes []string) *ScanPreview {
	p := &ScanPreview{Mode: mode, Scope: scope, Sources: sources, Notes: notes}
	// 去重：provider+uid 优先，其次 provider+token/cookie（与导入同口径，公共实现）
	dedup := dedupCands(cands)
	scanID := cacheScan(mode, scope, dedup)
	p.ScanID = scanID
	for i, c := range dedup {
		item := CandPreviewItem{
			ID:         i,
			Provider:   c.Provider,
			Label:      firstNonEmptyStr(c.Name, store.ProviderLabel(c.Provider)+" 账号"),
			Detail:     c.Detail,
			Region:     c.Region,
			HasToken:   c.Token != "" || c.Cookie != "",
			HasRefresh: c.Refresh != "",
			IsCookie:   c.Cookie != "",
			ExpiresAt:  c.ExpiresAt,
		}
		// 已在账号库（同 provider+uid）→ 标注"原位更新"
		if c.UID != "" {
			if ex, ok := s.Store.FindAccountByProviderUID(c.Provider, c.UID); ok {
				item.Existing = ex.Name
			}
		}
		item.Expired = candExpired(c)
		item.SessionType = c.SessionType
		item.SourcePath = c.SourcePath
		p.Items = append(p.Items, item)
	}
	p.Found = len(p.Items)
	return p
}

// ─── 三个扫描入口 ───

// ScanLocalAll 全盘已知位置扫描（预览，不验证不入库）。
func (s *Service) ScanLocalAll() *ScanPreview {
	rep := &ImportReport{}
	var cands []candProvider
	cands = append(cands, s.collectAutoClaw(rep, autoclaw.Scan(nil))...)
	cands = append(cands, s.collectBrowserCands(rep)...)
	cands = append(cands, s.collectWorkBuddyCands(rep)...)
	cands = append(cands, s.collectMiniMaxCands(rep)...)
	cands = append(cands, s.collectTraeCands(rep)...)
	cands = append(cands, s.collectV3Cands(rep)...)
	return s.previewFromCands("all", "", cands, rep.Sources, rep.Notes)
}

// dirKind 目录/路径特征 → 命中的产品线集合。
type dirKind struct {
	Provider string
	Why      string
}

// detectDirKinds 判断用户选的目录属于哪些产品线（路径特征 + 内容特征）。
func detectDirKinds(dir string) []dirKind {
	var out []dirKind
	low := strings.ToLower(dir)
	base := filepath.Base(dir)
	add := func(p, why string) {
		for _, k := range out {
			if k.Provider == p {
				return
			}
		}
		out = append(out, dirKind{p, why})
	}
	// 路径特征
	switch {
	case strings.Contains(low, "autoclaw"), strings.Contains(low, "autoglm"):
		add(store.ProviderAutoClaw, "路径含 AutoClaw/AutoGLM")
	case strings.Contains(low, "codebuddyextension"), strings.Contains(low, "workbuddy"):
		add(store.ProviderWorkBuddy, "路径含 CodeBuddyExtension/WorkBuddy")
		add(store.ProviderWorkBuddyIntl, "路径含 CodeBuddyExtension/WorkBuddy")
	case strings.Contains(low, ".minimax"), strings.Contains(low, "minimax"):
		add(store.ProviderMiniMax, "路径含 MiniMax")
	case strings.Contains(low, ".qoder"), strings.Contains(low, "qoder"):
		add(store.ProviderQoder, "路径含 Qoder")
		add(store.ProviderQoderCN, "路径含 Qoder")
	case strings.Contains(low, "trae"):
		add(store.ProviderTrae, "路径含 Trae")
	case strings.Contains(low, "catpaw"), strings.Contains(low, "catpaw-moon"):
		add(store.ProviderCatpaw, "路径含 CatPaw")
	case strings.Contains(low, "loomy"):
		add(store.ProviderLoomy, "路径含 Loomy")
	case strings.Contains(low, "mirasim"):
		add(store.ProviderMirasim, "路径含 Mirasim")
	case strings.Contains(low, "user data"), strings.Contains(low, "local storage"), strings.Contains(low, "leveldb"):
		return []dirKind{{"browser", "路径是浏览器数据目录"}}
	}
	// 内容特征（只看顶层，白名单文件名）
	has := func(name string) bool {
		st, err := os.Stat(filepath.Join(dir, name))
		return err == nil && !st.IsDir()
	}
	isDir := func(name string) bool {
		st, err := os.Stat(filepath.Join(dir, name))
		return err == nil && st.IsDir()
	}
	if isDir("accounts") || has("auth.json") || has("data-location.json") {
		add(store.ProviderAutoClaw, "存在 accounts/ 或 auth.json 或 data-location.json")
	}
	if has("auth.json") {
		// 内容区分：MiniMax auth.json 有 records；AutoClaw 1.x auth.json 有 userInfo/token
		var probe struct {
			Records  map[string]any `json:"records"`
			UserInfo map[string]any `json:"userInfo"`
		}
		if readJSONFileStruct(filepath.Join(dir, "auth.json"), &probe) {
			if probe.Records != nil {
				add(store.ProviderMiniMax, "auth.json 含 records（MiniMax 客户端凭据）")
			}
			if probe.UserInfo != nil {
				add(store.ProviderAutoClaw, "auth.json 含 userInfo（AutoClaw 1.x 凭据）")
			}
		}
	}
	if has("catx-credential.json") {
		add(store.ProviderCatpaw, "存在 catx-credential.json")
	}
	if has("auth-session.json") {
		add(store.ProviderLoomy, "存在 auth-session.json")
	}
	if has("setting.json") {
		add(store.ProviderMirasim, "存在 setting.json")
	}
	if isDir("Local Storage") || isDir("local storage") {
		return []dirKind{{"browser", "存在 Local Storage 目录（浏览器 profile）"}}
	}
	if has("storage.json") {
		add(store.ProviderTrae, "存在 storage.json")
	}
	if base == "auth" {
		add(store.ProviderMiniMax, "目录为 auth/（MiniMax 凭据层）")
	}
	if len(out) == 0 {
		out = append(out, dirKind{"unknown", "未识别出产品线，将做受限的通用匹配"})
	}
	return out
}

// ScanLocalDir 自选目录扫描：只匹配该目录所属的产品线，绝不全量扫。
func (s *Service) ScanLocalDir(dir string) (*ScanPreview, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, errConst("目录为空")
	}
	st, err := os.Stat(dir)
	if err != nil {
		return nil, errFmt("目录不可读：%v", err)
	}
	if !st.IsDir() {
		return s.ScanLocalFile(dir, "")
	}
	kinds := detectDirKinds(dir)
	rep := &ImportReport{}
	var cands []candProvider
	var kindsNote []string
	browserScoped := false
	for _, k := range kinds {
		kindsNote = append(kindsNote, k.Provider+"（"+k.Why+"）")
		switch k.Provider {
		case store.ProviderAutoClaw:
			cands = append(cands, s.collectAutoClaw(rep, autoclaw.ScanDir(dir, scanUp()))...)
		case store.ProviderWorkBuddy, store.ProviderWorkBuddyIntl:
			cands = append(cands, s.collectWorkBuddyDir(dir, rep)...)
		case store.ProviderMiniMax:
			cands = append(cands, s.collectMiniMaxDir(dir, rep)...)
		case store.ProviderQoder, store.ProviderQoderCN:
			cands = append(cands, s.collectQoderCands(rep)...)
		case store.ProviderTrae:
			cands = append(cands, s.collectTraeDir(dir, rep)...)
		case store.ProviderCatpaw:
			cands = append(cands, s.collectCatpawCands(rep)...)
		case store.ProviderLoomy:
			cands = append(cands, s.collectLoomyCands(rep)...)
		case store.ProviderMirasim:
			cands = append(cands, s.collectMirasimCands(rep)...)
		case "browser":
			cands = append(cands, s.collectBrowserDir(dir, rep)...)
			browserScoped = true
		}
	}
	// 兜底：通用受限扫描（识别出 unknown 或只命中部分文件时）
	if !browserScoped {
		cands = append(cands, s.genericBoundedScan(dir, rep)...)
	}
	if len(kindsNote) > 0 {
		rep.Notes = append([]string{"目录识别：" + strings.Join(kindsNote, "；")}, rep.Notes...)
	}
	if len(cands) == 0 && len(rep.Sources) == 0 {
		rep.Notes = append(rep.Notes, "该目录下没有找到任何已知产品线的凭据文件（支持 AutoClaw / WorkBuddy / MiniMax / Trae / Qoder / 豆包外的 cookie 线 / 浏览器 localStorage）")
	}
	prev := s.previewFromCands("dir", dir, cands, rep.Sources, rep.Notes)
	for _, k := range kinds {
		if k.Provider != "unknown" {
			prev.Kinds = append(prev.Kinds, k.Provider)
		}
	}
	return prev, nil
}

// ScanLocalFile 自选文件扫描（.enc / auth.json / storage.json / *.info / JSON token）。
func (s *Service) ScanLocalFile(path, providerHint string) (*ScanPreview, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errConst("文件路径为空")
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, errFmt("文件不可读：%v", err)
	}
	if st.IsDir() {
		return s.ScanLocalDir(path)
	}
	if st.Size() > 8<<20 {
		return nil, errConst("文件超过 8MB，不是凭据文件")
	}
	rep := &ImportReport{}
	var cands []candProvider
	base := strings.ToLower(filepath.Base(path))
	dir := filepath.Dir(path)
	switch {
	case strings.HasSuffix(base, ".enc"):
		cands = append(cands, s.candFromEncFile(path, dir, rep)...)
	case base == "auth.json":
		cands = append(cands, s.candFromAuthJSON(path, rep)...)
	case base == "storage.json":
		cands = append(cands, s.candFromStorageJSON(path, rep)...)
	case base == "catx-credential.json":
		cands = append(cands, s.collectCatpawCands(rep)...)
	case base == "auth-session.json":
		cands = append(cands, s.collectLoomyCands(rep)...)
	case base == "setting.json":
		cands = append(cands, s.collectMirasimCands(rep)...)
	case strings.HasSuffix(base, ".info"):
		cands = append(cands, s.collectWorkBuddyDir(dir, rep)...)
	case providerHint != "":
		cands = append(cands, s.candFromTokenFile(path, providerHint, rep)...)
	default:
		// 内容兜底：JSON / JWT 文本
		cands = append(cands, s.candFromEncFile(path, dir, rep)...)
	}
	if len(cands) == 0 && providerHint == "" {
		rep.Notes = append(rep.Notes, "无法识别该文件类型；可在「选择产品线」后重试（按所选产品线把文件内容当作 token 解析）")
	}
	return s.previewFromCands("file", path, cands, rep.Sources, rep.Notes), nil
}

// ─── 按目录/文件的限定收集器 ───

// collectWorkBuddyDir 只在用户选中的目录里读 WorkBuddy 会话。
func (s *Service) collectWorkBuddyDir(dir string, rep *ImportReport) []candProvider {
	clientPath := workbuddy.ClientPath(s.Store.GetSettings().WbClientPath)
	sessions, _, errs := workbuddy.ReadSessions(dir, clientPath)
	for _, e := range errs {
		rep.Notes = append(rep.Notes, "WorkBuddy："+e)
	}
	rep.Sources = append(rep.Sources, "WorkBuddy（自选目录）："+dir)
	return s.wbSessionsToCands(sessions)
}

// collectMiniMaxDir 指定目录里的 MiniMax auth.json。
func (s *Service) collectMiniMaxDir(dir string, rep *ImportReport) []candProvider {
	cand, ok := minimaxCandFromPath(dir, rep)
	if !ok {
		return nil
	}
	return []candProvider{cand}
}

// collectTraeDir 指定目录里的 Trae storage.json。
func (s *Service) collectTraeDir(dir string, rep *ImportReport) []candProvider {
	live, err := trae.ReadLive(dir)
	rep.Sources = append(rep.Sources, "Trae（自选目录）："+dir)
	if err != nil {
		rep.Notes = append(rep.Notes, "Trae："+err.Error())
		return nil
	}
	return []candProvider{traeLiveCand(live)}
}

// collectBrowserDir 指定浏览器 profile/leveldb 目录（也支持选到 User Data 根）。
func (s *Service) collectBrowserDir(dir string, rep *ImportReport) []candProvider {
	// 允许选到 profile 根（含 Local Storage）、leveldb 目录本身，或 User Data 根（遍历各 profile）
	ldbDirs := []string{}
	if st, err := os.Stat(filepath.Join(dir, "Local Storage", "leveldb")); err == nil && st.IsDir() {
		ldbDirs = append(ldbDirs, filepath.Join(dir, "Local Storage", "leveldb"))
	} else if st, err := os.Stat(filepath.Join(dir, "Local Storage")); err == nil && st.IsDir() {
		ldbDirs = append(ldbDirs, filepath.Join(dir, "Local Storage", "leveldb"))
	} else if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			ld := filepath.Join(dir, e.Name(), "Local Storage", "leveldb")
			if st, err := os.Stat(ld); err == nil && st.IsDir() {
				ldbDirs = append(ldbDirs, ld)
			}
		}
	}
	if len(ldbDirs) == 0 {
		ldbDirs = append(ldbDirs, dir) // 用户可能直接选了 leveldb 目录
	}
	var out []candProvider
	for _, ldb := range ldbDirs {
		hits, bRep := localscan.CollectDir(ldb)
		rep.Sources = append(rep.Sources, "浏览器（自选目录）："+ldb)
		if bRep != nil {
			for _, n := range bRep.Notes {
				rep.Notes = append(rep.Notes, "浏览器："+n)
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
	}
	return out
}

// ─── 单文件解析器 ───

// candFromEncFile 解一个 .enc（或明文 token 文件），按 AutoClaw safeStorage 口径。
func (s *Service) candFromEncFile(path, dir string, rep *ImportReport) []candProvider {
	blob, err := os.ReadFile(path)
	if err != nil {
		rep.Notes = append(rep.Notes, "文件读取失败："+err.Error())
		return nil
	}
	up := scanUp()
	if up == nil {
		up = autoclaw.DPAPIUnprotector()
	}
	// Windows 主路径（v10+DPAPI）不依赖 Local State；测试/AES-GCM 兜底需要 Local State
	// —— 用户可能选到账号目录内的文件，逐级向上找 Local State（最多 3 层）。
	var plain []byte
	var derr error
	lsDirs := []string{dir}
	cur := dir
	for i := 0; i < 3; i++ {
		cur = filepath.Dir(cur)
		lsDirs = append(lsDirs, cur)
	}
	for _, lsDir := range lsDirs {
		plain, derr = autoclaw.DecryptSafeStorageBlob(blob, up, lsDir)
		if derr == nil {
			break
		}
	}
	if derr != nil {
		rep.Notes = append(rep.Notes, fmt.Sprintf("解密失败（%d 字节，%v）：该文件不是 Electron safeStorage 格式或已损坏", len(blob), derr))
		return nil
	}
	at, rt, did := autoclaw.ParseCredsJSON(plain)
	if at == "" {
		at = autoclaw.ExtractTokenPlain(plain)
	}
	if at == "" && rt == "" {
		rep.Notes = append(rep.Notes, "解密成功但文件里没有可识别的 token")
		return nil
	}
	c := candProvider{
		Provider: store.ProviderAutoClaw,
		Token:    at,
		Refresh:  rt,
		DeviceID: firstNonEmptyStr(did, autoclaw.DeviceIDOfToken(at), autoclaw.DeviceIDOfToken(rt)),
		Name:     "",
		Region:   autoclaw.RegionOfToken(firstNonEmptyStr(at, rt)),
		UID:      autoclaw.UserIDOfToken(firstNonEmptyStr(at, rt)),
		Detail:   "自选文件：" + filepath.Base(path),
	}
	return []candProvider{c}
}

// candFromAuthJSON auth.json：MiniMax（records）优先，AutoClaw 1.x 兜底。
func (s *Service) candFromAuthJSON(path string, rep *ImportReport) []candProvider {
	if cand, ok := minimaxCandFromPath(filepath.Dir(path), rep); ok {
		return []candProvider{cand}
	}
	// AutoClaw 1.x：auth.json 需在 userData 根（Local State 兜底路径）
	rep.Notes = append(rep.Notes, "按 AutoClaw 1.x auth.json 解析（MiniMax records 未命中）")
	acRep := autoclaw.ScanDir(filepath.Dir(path), nil)
	return s.collectAutoClaw(rep, acRep)
}

// candFromStorageJSON Trae storage.json。
func (s *Service) candFromStorageJSON(path string, rep *ImportReport) []candProvider {
	live, err := trae.ReadLive(filepath.Dir(path))
	if err != nil {
		rep.Notes = append(rep.Notes, "Trae："+err.Error())
		return nil
	}
	return []candProvider{traeLiveCand(live)}
}

// candFromTokenFile 把任意文本文件按指定产品线的 token 解析。
func (s *Service) candFromTokenFile(path, provider string, rep *ImportReport) []candProvider {
	data, err := os.ReadFile(path)
	if err != nil {
		rep.Notes = append(rep.Notes, "文件读取失败："+err.Error())
		return nil
	}
	text := string(data)
	tok := autoclaw.ExtractTokenPlain(data)
	if tok == "" {
		tok = strings.TrimSpace(text)
		if len(tok) > 4096 || strings.ContainsAny(tok, " \n\r\t") {
			rep.Notes = append(rep.Notes, "文件内容不是可识别的 token（过长或含空白）")
			return nil
		}
	}
	return []candProvider{{
		Provider: provider,
		Token:    api.BareToken(tok),
		Detail:   "自选文件：" + filepath.Base(path) + "（按 " + store.ProviderLabel(provider) + " 解析）",
	}}
}

// ─── 通用受限扫描（目录模式兜底） ───

var heavyDirNames = map[string]bool{
	"runtime": true, "node_modules": true, "cache": true, "code cache": true,
	"gpucache": true, "artifacts": true, ".git": true, "logs": true, "log": true,
	"crashes": true, "crashpad": true, "vendor": true, "dist": true, "build": true,
	"output": true, "temp": true, "tmp": true, "dagi": true, "skills": true,
	"plugins": true, "extensions": true, "workspaces": true, "projects": true,
	"heapdump": true, "dawngraphite": true, "dawnwebgpu": true, "shadercache": true,
	"gradedb": true, "network": true, "shared dictionary": true, "component_crx_cache": true,
}

var whitelistFileNames = map[string]string{
	"auth.json":            "authjson",
	"catx-credential.json": "catpaw",
	"auth-session.json":    "loomy",
	"setting.json":         "mirasim",
	"storage.json":         "trae",
}

// genericBoundedScan 受限通用扫描：限深 4 层 / 4000 文件 / 跳过大目录，
// 按文件名白名单路由到对应产品线解析器；*.enc 按 AutoClaw safeStorage 处理。
func (s *Service) genericBoundedScan(dir string, rep *ImportReport) []candProvider {
	var out []candProvider
	encDirs := map[string][]string{} // 账号目录 → enc 文件列表
	scanned := 0
	depth := func(p string) int { return strings.Count(strings.TrimPrefix(p, dir), string(filepath.Separator)) }
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if scanned > 4000 {
			return filepath.SkipAll
		}
		name := d.Name()
		if d.IsDir() {
			if p != dir && (heavyDirNames[strings.ToLower(name)] || depth(p) >= 5) {
				return filepath.SkipDir
			}
			return nil
		}
		scanned++
		low := strings.ToLower(name)
		switch {
		case strings.HasSuffix(low, ".enc"):
			if fi, e2 := d.Info(); e2 == nil && fi.Size() <= 1<<20 {
				encDirs[filepath.Dir(p)] = append(encDirs[filepath.Dir(p)], p)
			}
		case whitelistFileNames[low] != "":
			if fi, e2 := d.Info(); e2 == nil && fi.Size() <= 8<<20 {
				out = append(out, s.routeWhitelistFile(low, p, filepath.Dir(p), rep)...)
			}
		case strings.HasSuffix(low, ".info"):
			if fi, e2 := d.Info(); e2 == nil && fi.Size() <= 1<<20 {
				out = append(out, s.candFromWbInfo(p, rep)...)
			}
		}
		return nil
	})
	if scanned > 0 {
		rep.Notes = append(rep.Notes, fmt.Sprintf("通用匹配：已受限扫描 %d 个文件（跳过 runtime/缓存等大目录）", scanned))
	}
	// 每个账号目录聚合成一个候选（复用账号目录解密逻辑）
	for _, acctDir := range sortedKeys(encDirs) {
		rep.Sources = append(rep.Sources, "AutoClaw（自选目录）："+acctDir)
		c := scanAccountDirCand(acctDir, rep)
		if c != nil {
			out = append(out, *c)
		}
	}
	return out
}

// routeWhitelistFile 白名单文件 → 对应产品线候选。
func (s *Service) routeWhitelistFile(low, path, dir string, rep *ImportReport) []candProvider {
	switch whitelistFileNames[low] {
	case "authjson":
		return s.candFromAuthJSON(path, rep)
	case "trae":
		return s.candFromStorageJSON(path, rep)
	case "catpaw":
		rep.Sources = append(rep.Sources, "妙手（自选目录）："+dir)
		return s.collectCatpawCands(rep)
	case "loomy":
		rep.Sources = append(rep.Sources, "Loomy（自选目录）："+dir)
		return s.collectLoomyCands(rep)
	case "mirasim":
		rep.Sources = append(rep.Sources, "Mirasim（自选目录）："+dir)
		return s.collectMirasimCands(rep)
	}
	return nil
}

func sortedKeys(m map[string][]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// ─── 勾选导入 ───

// candExpired 候选凭据是否已过期（预览默认不勾选 + 导入分类用）。
func candExpired(c candProvider) bool {
	t := parseISOTime(c.ExpiresAt)
	return !t.IsZero() && t.Before(time.Now())
}

// ImportCandidates 只导入用户勾选的候选。
// 分类入库（规范 §2.2 + 实测 BUG-K）：验证失败不再以可用账号入库——
//
//	所有未验证成功的候选一律 Enabled=false（不参与自动签到，调度器不再空转）：
//	  needs_relogin / expired → UI「需重新登录」分组，提供「重新登录」入口；
//	  network_error / rate_limited → 暂时性失败，手动「刷新额度」成功后自动复启用
//	  （markVerifiedIfPending）；
//	  unsupported → 不入库（只记报告）。
func (s *Service) ImportCandidates(scanID string, ids []int) *ImportReport {
	b := takeScan(scanID)
	if b == nil {
		return &ImportReport{Errors: []string{"扫描结果已过期（超过 15 分钟），请重新扫描"}}
	}
	want := map[int]bool{}
	for _, id := range ids {
		want[id] = true
	}
	rep := &ImportReport{Sources: []string{"范围：" + scopeLabel(b.mode, b.scope)}}
	importedAny := false
	for i, c := range b.cands {
		if !want[i] {
			continue
		}
		rep.Details = append(rep.Details, c.Detail)
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		name, err := s.verifyStoreCandidate(ctx, c)
		cancel()
		if err != nil {
			if kept := s.storeUnverified(c, err); kept != "" {
				rep.Found++
				rep.Imported = append(rep.Imported, kept)
				rep.Errors = append(rep.Errors, c.Detail+" → "+kept+"：验证未通过已按分类入库（"+err.Error()+"）")
				importedAny = true
				continue
			}
			rep.Errors = append(rep.Errors, c.Detail+" → 导入失败："+err.Error())
			continue
		}
		rep.Found++
		rep.Imported = append(rep.Imported, name)
		importedAny = true
	}
	if !importedAny && len(rep.Errors) == 0 {
		rep.Notes = append(rep.Notes, "未选择任何候选")
	}
	s.emitAccounts()
	return rep
}

func scopeLabel(mode, scope string) string {
	switch mode {
	case "dir":
		return "自选目录 " + scope
	case "file":
		return "自选文件 " + scope
	default:
		return "全盘已知位置"
	}
}

// storeUnverified 验证失败的候选按分类入库。
// 返回显示名；无法构造账号（连名字都没有/分类为 unsupported）时返回空串。
// 凭据纪律：LastResult.Status 存分类（needs_relogin/expired/network_error/rate_limited），
// 不再使用含糊的 "verify_failed"；
// 实测 BUG-K 口径：所有未验证成功的候选一律 Enabled=false（包括暂时性失败），
// 不参与自动签到；手动「刷新额度」成功后由 markVerifiedIfPending 自动复启用。
func (s *Service) storeUnverified(c candProvider, why error) string {
	provider := c.Provider
	if provider == "" {
		return ""
	}
	cls := Classify(why)
	if cls == ClassUnsupported {
		return ""
	}
	uid := c.UID
	if uid == "" {
		sum := sha256.Sum256([]byte(firstNonEmptyStr(c.Token, c.Cookie)))
		uid = hex.EncodeToString(sum[:])[:12]
	}
	// 同账号已存在：只更新状态提示，不覆盖凭据（避免可用凭据被坏候选冲掉）
	if existing, ok := s.Store.FindAccountByProviderUID(provider, uid); ok {
		_ = s.Store.WithAccounts(func(list []store.Account) []store.Account {
			for i := range list {
				if list[i].ID == existing.ID {
					list[i].LastResult = &store.Result{
						Status:  string(cls),
						Message: "最近一次导入校验未通过（保留原凭据）：" + why.Error(),
						At:      store.NowISO(),
					}
					// 未验证成功一律停用（不覆盖凭据，等待下一次验证/重登）
					list[i].Enabled = false
				}
			}
			return list
		})
		return existing.Name + "（" + cls.UserHint() + "）"
	}
	name := firstNonEmptyStr(c.Name, store.ProviderLabel(provider)+" "+shortUID(uid))
	if (cls == ClassNeedsRelogin || cls == ClassExpired) && !strings.Contains(name, "（") {
		name = name + "（需重新登录）"
	}
	a := store.Account{
		ID:           api.NewUUID(),
		Name:         name,
		Provider:     provider,
		Token:        mustSeal(s, c.Token),
		RefreshToken: mustSeal(s, c.Refresh),
		Cookie:       mustSeal(s, c.Cookie),
		UID:          uid,
		DeviceID:     c.DeviceID,
		Region:       c.Region,
		Host:         c.Host,
		Source:       "local-import",
		Enabled:      false, // 未验证成功一律停用（实测 BUG-K：不再以可重试名义参与调度）
		CreatedAt:    store.NowISO(),
		ExpiresAt:    c.ExpiresAt,
		Meta:         c.Meta,
		LastResult: &store.Result{
			Status:  string(cls),
			Message: "导入时校验未通过（" + cls.UserHint() + "）：" + why.Error(),
			At:      store.NowISO(),
		},
	}
	if a.Token == "" && a.Cookie == "" {
		return ""
	}
	if err := s.Store.PutAccount(a); err != nil {
		return ""
	}
	if cls == ClassNetworkError || cls == ClassRateLimited {
		s.Log("warn", "IMPORT", fmt.Sprintf("候选已入库为「%s」（暂时性失败，已停用；点「刷新额度」验证成功后自动启用）：%s：%s（%s）",
			StateLabel(string(cls)), store.ProviderLabel(provider), name, why.Error()))
	} else {
		s.Log("warn", "IMPORT", fmt.Sprintf("候选已入库为「%s」（不参与自动签到）：%s：%s（%s）",
			StateLabel(string(cls)), store.ProviderLabel(provider), name, why.Error()))
	}
	return name
}
