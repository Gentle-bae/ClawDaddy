package workbuddy

// ─── 本机 WorkBuddy 客户端凭据（workbuddyLocal.js 对齐） ───
//
// WorkBuddy（与 CodeBuddy CLI / 插件共用）把会话存成明文 JSON：
//   Windows: %LOCALAPPDATA%\CodeBuddyExtension\Data\Public\auth\<认证ID>.info
// 文件结构：{ account: { uid, nickname, phoneNumber, enterpriseId… },
//            auth: { accessToken, refreshToken, expiresAt, domain… }, accounts: [...] }
// WorkBuddy 5.6+ 的 auth.accessToken / refreshToken 可为 $wbEncrypted 信封：
// 密钥经官方 Electron（ELECTRON_RUN_AS_NODE=1）子进程的原生绑定提取。
//
// 切换账号：原子写入 workbuddy-desktop.info + 删除 .logged-out 标记（客户端监听文件自动应用）。

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type ctxT = context.Context

func contextWithTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}

// AuthDir 会话目录。
func AuthDir() string {
	local := os.Getenv("LOCALAPPDATA")
	if local == "" {
		home, _ := os.UserHomeDir()
		local = filepath.Join(home, "AppData", "Local")
	}
	return filepath.Join(local, "CodeBuddyExtension", "Data", "Public", "auth")
}

var currentRe = regexp.MustCompile(`(?i)^[a-z0-9-]+\.info$`)           // workbuddy-desktop.info
var historyRe = regexp.MustCompile(`(?i)^[a-z0-9-]+\.\d{4}-.*\.info$`) // workbuddy-desktop.<时间戳>.<pid>.<uuid>.info

// SessionAccount 一个本机会话（供入库）。
type SessionAccount struct {
	Token        string
	RefreshToken string
	ExpiresAt    string
	UID          string
	Name         string
	Email        string
	Phone        string
	Provider     string
	Domain       string
	EnterpriseID string
	// Session 模板（切换账号时原样还原；不含 accessToken/refreshToken 明文）
	Session map[string]any
	Current bool
	File    string
	FileMs  int64
	Detail  string
}

// ClientPath 探测本机客户端 exe（用于密钥提取；找不到返回空）。
//
// 候选口径（按实测优先级）：
//  1. 用户自定义路径（设置 WbClientPath）：接受启动器或运行时两种填法——
//     若填的是启动器 WorkBuddy.exe，自动解析同目录 versions\<ver>\WorkBuddy-app.exe
//     取最新版本（5.6+ 的 atRestSecretKey 原生绑定只在 Electron 运行时里）。
//  2. 版本化运行时：各安装根 versions\<ver>\WorkBuddy-app.exe / CodeBuddy-app.exe。
//  3. 常规启动器位置（%LOCALAPPDATA%\Programs\... 等），再尝试解析其 versions。
func ClientPath(customPath string) string {
	local := os.Getenv("LOCALAPPDATA")
	if local == "" {
		home, _ := os.UserHomeDir()
		local = filepath.Join(home, "AppData", "Local")
	}
	// 1. 自定义路径（启动器 → 运行时解析）
	if p := strings.TrimSpace(customPath); p != "" {
		if _, err := os.Stat(p); err == nil {
			if rt := resolveRuntimeExe(p); rt != "" {
				return rt
			}
			return p
		}
	}
	// 2. 版本化运行时优先（真正的 Electron 主进程）
	roots := []string{
		filepath.Join(local, "Programs", "WorkBuddy"),
		filepath.Join(local, "Programs", "WorkBuddyAI"),
		filepath.Join(local, "Programs", "CodeBuddy CN"),
		filepath.Join(local, "Programs", "CodeBuddy"),
		filepath.Join(local, "WorkBuddy"),
		filepath.Join(local, "WorkBuddyAI"),
		filepath.Join(local, "CodeBuddy CN"),
		filepath.Join(local, "CodeBuddy"),
	}
	for _, root := range roots {
		if rt := latestVersionedExe(root); rt != "" {
			return rt
		}
	}
	// 3. 常规启动器
	cands := []string{
		filepath.Join(local, "Programs", "WorkBuddy", "WorkBuddy.exe"),
		filepath.Join(local, "Programs", "WorkBuddyAI", "WorkBuddyAI.exe"),
		filepath.Join(local, "Programs", "CodeBuddy CN", "CodeBuddy CN.exe"),
		filepath.Join(local, "Programs", "CodeBuddy", "CodeBuddy.exe"),
		filepath.Join(local, "WorkBuddy", "WorkBuddy.exe"),
		filepath.Join(local, "WorkBuddyAI", "WorkBuddyAI.exe"),
		filepath.Join(local, "CodeBuddy CN", "CodeBuddy CN.exe"),
		filepath.Join(local, "CodeBuddy", "CodeBuddy.exe"),
	}
	for _, p := range cands {
		if _, err := os.Stat(p); err == nil {
			if rt := resolveRuntimeExe(p); rt != "" {
				return rt
			}
			return p
		}
	}
	return ""
}

// latestVersionedExe 安装根下 versions\<ver>\<App>-app.exe 取最新版本（无 versions 目录返回空）。
func latestVersionedExe(root string) string {
	if root == "" {
		return ""
	}
	ents, err := os.ReadDir(filepath.Join(root, "versions"))
	if err != nil {
		return ""
	}
	type ver struct {
		name string
		path string
	}
	var vs []ver
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		// 目录名形如 5.12.3 / 2.108.1；优先 <RootName>-app.exe，兜底该版本目录内任意 *-app.exe
		appExe := filepath.Join(root, "versions", e.Name(), filepath.Base(root)+"-app.exe")
		if _, err := os.Stat(appExe); err != nil {
			if appExe = firstAppExe(filepath.Join(root, "versions", e.Name())); appExe == "" {
				continue
			}
		}
		vs = append(vs, ver{e.Name(), appExe})
	}
	if len(vs) == 0 {
		return ""
	}
	sort.Slice(vs, func(i, j int) bool { return compareVer(vs[i].name, vs[j].name) >= 0 })
	return vs[0].path
}

// firstAppExe 版本目录内找第一个 *-app.exe（Electron 运行时命名惯例）。
func firstAppExe(verDir string) string {
	ents, err := os.ReadDir(verDir)
	if err != nil {
		return ""
	}
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), "-app.exe") {
			continue
		}
		return filepath.Join(verDir, e.Name())
	}
	return ""
}

// resolveRuntimeExe 传入 exe 若是启动器（同目录存在 versions\<ver>\*-app.exe），返回运行时路径。
func resolveRuntimeExe(exe string) string {
	if exe == "" {
		return ""
	}
	root := filepath.Dir(exe)
	if rt := latestVersionedExe(root); rt != "" {
		return rt
	}
	// 用户可能直接填了安装根目录而非 exe
	if st, err := os.Stat(exe); err == nil && st.IsDir() {
		return latestVersionedExe(exe)
	}
	return ""
}

// compareVer 语义化版本比较（返回 >0 表示 a 更新）。非数字段按字符串比。
func compareVer(a, b string) int {
	as := strings.Split(strings.TrimPrefix(strings.TrimSpace(a), "v"), ".")
	bs := strings.Split(strings.TrimPrefix(strings.TrimSpace(b), "v"), ".")
	for i := 0; i < len(as) || i < len(bs); i++ {
		var ai, bi int
		if i < len(as) {
			ai, _ = strconv.Atoi(as[i])
		}
		if i < len(bs) {
			bi, _ = strconv.Atoi(bs[i])
		}
		if ai != bi {
			if ai > bi {
				return 1
			}
			return -1
		}
	}
	return 0
}

// keyFailAt 密钥提取失败退避（60s 内不重复起子进程）。
var (
	keyCache  []byte
	keyFailAt int64
)

func keyBackoff() bool {
	return keyFailAt > 0 && time.Now().UnixMilli()-keyFailAt < 60000
}

// GetMasterKey 经官方 Electron 子进程提取 atRestSecretKey（绝不写盘、绝不写日志）。
// clientPath 为空或失败返回 nil。
func GetMasterKey(clientPath string) []byte {
	if keyCache != nil {
		return keyCache
	}
	if keyBackoff() {
		return nil
	}
	exe := clientPath
	if exe == "" {
		return nil
	}
	script := strings.Join([]string{
		"const b = process._linkedBinding('electron_browser_workbuddy_storage');",
		"const p = JSON.parse(b.loggerGet());",
		"if (p && typeof p.atRestSecretKey === 'string') process.stdout.write(p.atRestSecretKey);",
	}, "\n")
	ctx, cancel := contextWithTimeout(5 * time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-e", script)
	cmd.Env = append(os.Environ(), "ELECTRON_RUN_AS_NODE=1")
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = nil
	cmd.Stdin = nil
	if err := cmd.Run(); err != nil {
		keyFailAt = time.Now().UnixMilli()
		return nil
	}
	keyRaw := strings.TrimSpace(stdout.String())
	if len(keyRaw) < 16 {
		keyFailAt = time.Now().UnixMilli()
		return nil
	}
	h := sha256.Sum256([]byte(keyRaw))
	keyCache = h[:]
	return keyCache
}

// ResetKeyCache 测试钩子/重新提取。
func ResetKeyCache() { keyCache = nil; keyFailAt = 0 }

// ReadSessions 读全部会话文件（当前 + 历史，按 uid 去重保最新）。
// clientPath：加密会话需要官方客户端提取密钥；为空时明文会话照常收割。
func ReadSessions(dir, clientPath string) ([]*SessionAccount, string, []string) {
	var errs []string
	if strings.TrimSpace(dir) == "" {
		dir = AuthDir()
	}
	names, err := os.ReadDir(dir)
	if err != nil {
		return nil, dir, nil // 未安装 / 从未登录
	}
	var key []byte
	byUID := map[string]*SessionAccount{}
	var uids []string
	for _, e := range names {
		name := e.Name()
		if e.IsDir() || (!currentRe.MatchString(name) && !historyRe.MatchString(name)) {
			continue
		}
		file := filepath.Join(dir, name)
		current := !historyRe.MatchString(name)
		if current {
			if _, err := os.Stat(file + ".logged-out"); err == nil {
				continue // 已登出
			}
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			errs = append(errs, filepath.Base(file)+" 读取失败")
			continue
		}
		var session map[string]any
		if err := json.Unmarshal(raw, &session); err != nil {
			errs = append(errs, filepath.Base(file)+" JSON 解析失败")
			continue
		}
		// 深度解密 $wbEncrypted（先确认需要密钥再提取，避免无谓子进程）
		if sessionHasEnvelope(session) {
			if key == nil {
				key = GetMasterKey(clientPath)
			}
			if key != nil {
				dec := DecryptSessionDeep(session, key).(map[string]any)
				session = dec
			}
		}
		rec := sessionToAccount(session, raw, current)
		if rec == nil {
			continue
		}
		fi, _ := e.Info()
		var fileMs int64
		if fi != nil {
			fileMs = fi.ModTime().UnixMilli()
		}
		rec.Current = current
		rec.File = file
		rec.FileMs = fileMs
		rec.Detail = filepath.Base(file)
		prev, ok := byUID[rec.UID]
		if !ok || (rec.Current && !prev.Current) || (rec.Current == prev.Current && rec.FileMs > prev.FileMs) {
			if !ok {
				uids = append(uids, rec.UID)
			}
			byUID[rec.UID] = rec
		}
	}
	sort.Slice(uids, func(i, j int) bool { return uids[i] < uids[j] })
	out := make([]*SessionAccount, 0, len(uids))
	for _, uid := range uids {
		out = append(out, byUID[uid])
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Current != out[j].Current {
			return out[i].Current
		}
		return out[i].FileMs > out[j].FileMs
	})
	return out, dir, errs
}

func sessionHasEnvelope(session map[string]any) bool {
	found := false
	var walk func(node any)
	walk = func(node any) {
		if found || node == nil {
			return
		}
		switch t := node.(type) {
		case map[string]any:
			if IsEncrypted(t) {
				found = true
				return
			}
			for _, v := range t {
				walk(v)
			}
		case []any:
			for _, v := range t {
				walk(v)
			}
		}
	}
	walk(session)
	return found
}

// sessionToAccount 会话 JSON → 账号记录（不含网络请求）。失败返回 nil。
func sessionToAccount(session map[string]any, raw []byte, current bool) *SessionAccount {
	auth, _ := session["auth"].(map[string]any)
	if auth == nil {
		return nil
	}
	token, _ := auth["accessToken"].(string)
	if strings.TrimSpace(token) == "" {
		return nil
	}
	info := InspectToken(token)
	if info.Provider == "" {
		return nil
	}
	acc, _ := session["account"].(map[string]any)
	phone := strOf(acc["phoneNumber"])
	if strings.Contains(phone, "*") || phone == "" {
		if info.Phone != "" {
			phone = info.Phone
		}
	}
	// 会话模板：auth 去掉 accessToken/refreshToken（凭据另走加密存储）
	authRest := map[string]any{}
	for k, v := range auth {
		if k == "accessToken" || k == "refreshToken" {
			continue
		}
		authRest[k] = v
	}
	tpl := map[string]any{
		"account":  acc,
		"auth":     authRest,
		"accounts": anySlice(session["accounts"]),
	}
	if all, ok := session["allAccounts"].([]any); ok {
		tpl["allAccounts"] = all
	}
	out := &SessionAccount{
		Token:        token,
		RefreshToken: strOf(auth["refreshToken"]),
		UID:          firstNonEmpty(strOf(acc["uid"]), info.UID),
		Name:         firstNonEmpty(strOf(acc["nickname"]), strOf(acc["name"]), info.Name),
		Email:        strOf(acc["email"]),
		Phone:        phone,
		Provider:     info.Provider,
		Domain:       firstNonEmpty(strOf(auth["domain"]), info.Host),
		EnterpriseID: strOf(acc["enterpriseId"]),
		Session:      tpl,
	}
	if v, ok := auth["expiresAt"].(float64); ok && v > 0 {
		out.ExpiresAt = time.UnixMilli(int64(v)).UTC().Format(time.RFC3339)
	}
	if out.ExpiresAt == "" {
		out.ExpiresAt = info.ExpiresAt
	}
	if out.UID == "" {
		return nil
	}
	return out
}

func strOf(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func anySlice(v any) []any {
	if s, ok := v.([]any); ok {
		return s
	}
	return []any{}
}

// WriteSession 把账号写成 WorkBuddy 当前会话（切换客户端登录）。
// template 原会话模板（含加密标记时按信封封包写回）。
func WriteSession(account *SessionAccount, template map[string]any, clientPath string) (string, error) {
	s, _ := template["session"].(map[string]any)
	if s == nil {
		return "", fmt.Errorf("该账号缺少 WorkBuddy 会话信息，请从本机重新导入后再切换")
	}
	accTpl, _ := s["account"].(map[string]any)
	if accTpl == nil {
		return "", fmt.Errorf("该账号缺少 WorkBuddy 会话信息（account 缺失）")
	}
	dir := AuthDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	file := filepath.Join(dir, "workbuddy-desktop.info")

	authRest, _ := s["auth"].(map[string]any)
	encTemplate := isEncTemplate(authRest)
	var key []byte
	if encTemplate {
		key = GetMasterKey(clientPath)
		if key == nil {
			return "", fmt.Errorf("无法切换账号：目标账号为 WorkBuddy 5.6+ 加密凭据，且未能获取客户端解密密钥（请确认客户端安装路径）")
		}
	}
	var accessPayload any = account.Token
	if encTemplate {
		tpl := envelopeOf(authRest["accessToken"])
		sealed, err := SealEnvelope(account.Token, key, tpl)
		if err != nil {
			return "", err
		}
		accessPayload = sealed
	}
	refreshVal := account.RefreshToken
	if refreshVal == "" {
		if t, ok := authRest["refreshToken"].(string); ok {
			refreshVal = t
		}
	}
	var refreshPayload any = refreshVal
	if encTemplate && refreshVal != "" {
		tpl := envelopeOf(authRest["refreshToken"])
		sealed, err := SealEnvelope(refreshVal, key, tpl)
		if err != nil {
			return "", err
		}
		refreshPayload = sealed
	}
	var expiresAt any
	if account.ExpiresAt != "" {
		if t, err := time.Parse(time.RFC3339, account.ExpiresAt); err == nil {
			expiresAt = t.UnixMilli()
		}
	}
	if expiresAt == nil {
		if t, ok := authRest["expiresAt"]; ok {
			expiresAt = t
		}
	}
	session := map[string]any{
		"account":  accTpl,
		"auth":     withAuth(authRest, accessPayload, refreshPayload, expiresAt),
		"accounts": anySlice(s["accounts"]),
	}
	if all, ok := s["allAccounts"]; ok {
		session["allAccounts"] = all
	}
	data, err := json.MarshalIndent(session, "", "  ")
	if err != nil {
		return "", err
	}
	tmp := file + fmt.Sprintf(".%d.tmp", os.Getpid())
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, file); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	_ = os.Remove(file + ".logged-out")
	return file, nil
}

func withAuth(authRest map[string]any, access, refresh, expiresAt any) map[string]any {
	out := map[string]any{}
	for k, v := range authRest {
		out[k] = v
	}
	out["accessToken"] = access
	if refresh != nil {
		out["refreshToken"] = refresh
	}
	out["expiresAt"] = expiresAt
	out["lastRefreshTime"] = time.Now().UnixMilli()
	return out
}

func isEncTemplate(auth map[string]any) bool {
	if auth == nil {
		return false
	}
	return IsEncrypted(auth["accessToken"]) || IsEncrypted(auth["refreshToken"])
}

func envelopeOf(v any) *envBody {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	envB64, _ := m["envelope"].(string)
	if envB64 == "" {
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(envB64)
	if err != nil {
		return nil
	}
	var env envBody
	if json.Unmarshal(raw, &env) != nil {
		return nil
	}
	return &env
}
