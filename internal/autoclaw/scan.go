package autoclaw

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ─── 白名单式扫描 ───
//
// 经验教训（v1 失败根因）：AutoClaw userData 体积巨大（accounts/<key>/runtime/artifacts
// 上万条目），朴素 WalkDir 全文件读既慢又漏。凭据位置是固定的，必须白名单精确读取：
//
//      <userData>\accounts\<hash>\account-credentials.enc   ← 主凭据（解出 accessToken/refreshToken）
//      <userData>\accounts\<hash>\maas-access-token.enc     ← MaaS access token（备选来源）
//      <userData>\accounts\<hash>\device-credential.enc     ← 设备凭据（含 device_id 备份）
//      <userData>\accounts\<hash>\context-profile.enc       ← 上下文（可能含身份）
//      <userData>\maas-provider.enc                          ← userData 根的 MaaS 提供方
//      <userData>\accounts\<hash>\account-profile.json       ← 明文：昵称 / 手机号掩码 / uid
//      <userData>\device\device-id.json                      ← 明文：{ deviceId }
//      <userData>\device_identity.json / channel.json        ← 明文：设备与渠道标识
//
// 只碰上面这些，不进 runtime/。

// Credential 一个解出来的登录态。
type Credential struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	DeviceID     string `json:"device_id"`
	Region       string `json:"region"`  // cn / intl / ""
	UserID       string `json:"user_id"` // JWT/文件中的用户 id
	Name         string `json:"name"`    // 昵称或掩码手机号（明文来源）
	Source       string `json:"source"`  // 来源标签
	Detail       string `json:"detail"`  // 来源文件描述（报告用，绝不含凭据值）
}

// ScanAccount 扫描报告里的一条账号（脱敏）。
type ScanAccount struct {
	AccountKey string `json:"account_key,omitempty"`
	Name       string `json:"name"`
	UserID     string `json:"user_id,omitempty"`
	Region     string `json:"region,omitempty"`
	HasToken   bool   `json:"has_token"`
	HasRefresh bool   `json:"has_refresh"`
	Source     string `json:"source"`
	Files      string `json:"files"`
}

// ScanReport 扫描报告（不含任何凭据值）。
type ScanReport struct {
	UserData    string        `json:"user_data"`
	Redirected  bool          `json:"redirected"`
	Layout      string        `json:"layout"`
	Accounts    []ScanAccount `json:"accounts"`
	Credentials []Credential  `json:"-"` // 内部传递（JSON 输出不含）
	Notes       []string      `json:"notes"`
}

func (r *ScanReport) note(format string, args ...any) {
	r.Notes = append(r.Notes, fmt.Sprintf(format, args...))
}

// Scan 定位并扫描本机 AutoClaw 登录态。up 为 nil 时自动选平台实现。
func Scan(up Unprotector) *ScanReport {
	if up == nil {
		up = DPAPIUnprotector()
	}
	rep := &ScanReport{}
	loc := Locate()
	if loc == nil {
		rep.note("未找到 AutoClaw 桌面端数据目录（未安装或从未登录）")
		return rep
	}
	rep.UserData = loc.UserData
	rep.Redirected = loc.Redirected
	rep.Layout = loc.Layout
	if loc.Redirected {
		rep.note("检测到 data-location.json 重定向：%s → %s", loc.LauncherDir, loc.UserData)
	}
	var creds []Credential
	switch loc.Layout {
	case "v2":
		creds = scanV2(loc.UserData, up, rep)
	case "v1":
		creds = scanV1(loc.UserData, up, rep)
	default:
		rep.note("目录存在但既不是 2.x 布局（accounts/）也不是 1.x 布局（auth.json）：%s", loc.UserData)
	}
	rep.Credentials = dedupeCreds(creds)
	for _, c := range rep.Credentials {
		rep.Accounts = append(rep.Accounts, ScanAccount{
			Name:       orDefault(c.Name, "（昵称未知）"),
			UserID:     c.UserID,
			Region:     c.Region,
			HasToken:   c.AccessToken != "",
			HasRefresh: c.RefreshToken != "",
			Source:     c.Source,
			Files:      c.Detail,
		})
	}
	return rep
}

// ScanDir 用户自选目录扫描（导入自选）：把给定目录当作 AutoClaw userData 解析。
// 支持 2.x 布局（accounts/）、1.x 布局（auth.json），以及“选到 accounts 父目录的上一层”容错。
func ScanDir(dir string, up Unprotector) *ScanReport {
	if up == nil {
		up = DPAPIUnprotector()
	}
	rep := &ScanReport{}
	dir = strings.TrimSpace(dir)
	if dir == "" {
		rep.note("目录为空")
		return rep
	}
	info, err := os.Stat(dir)
	if err != nil {
		rep.note("目录不可读：%v", err)
		return rep
	}
	if !info.IsDir() {
		dir = filepath.Dir(dir)
	}
	// 容错：选到了 accounts/ 本身 → 上一层；选到了账号目录 → 上两层
	if filepath.Base(dir) == "accounts" {
		dir = filepath.Dir(dir)
	} else if _, err := os.Stat(filepath.Join(dir, "account-credentials.enc")); err == nil {
		dir = filepath.Dir(filepath.Dir(dir))
	}
	rep.UserData = dir
	switch {
	case isV2Layout(dir):
		rep.Layout = "v2"
		rep.Credentials = dedupeCreds(scanV2(dir, up, rep))
	case fileExists(filepath.Join(dir, "auth.json")):
		rep.Layout = "v1"
		rep.Credentials = dedupeCreds(scanV1(dir, up, rep))
	default:
		rep.note("该目录不是 AutoClaw 数据目录（既无 accounts/ 也无 auth.json）：%s", dir)
		return rep
	}
	for _, c := range rep.Credentials {
		rep.Accounts = append(rep.Accounts, ScanAccount{
			Name:       orDefault(c.Name, "（昵称未知）"),
			UserID:     c.UserID,
			Region:     c.Region,
			HasToken:   c.AccessToken != "",
			HasRefresh: c.RefreshToken != "",
			Source:     c.Source,
			Files:      c.Detail,
		})
	}
	return rep
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// scanV2 扫 2.x 布局：accounts/ 下所有账号目录（多账号收割，不止 active）。
func scanV2(userData string, up Unprotector, rep *ScanReport) []Credential {
	var out []Credential
	devID := readDeviceID(userData)
	accountsDir := filepath.Join(userData, "accounts")
	entries, err := os.ReadDir(accountsDir)
	if err != nil {
		rep.note("accounts/ 目录读取失败：%v", err)
		return nil
	}
	// 读 active 指针（仅用于报告标注）
	activeKey := readActiveKey(userData)
	var dirs []string
	for _, e := range entries {
		if e.IsDir() {
			dirs = append(dirs, e.Name())
		}
	}
	sort.Strings(dirs)
	for _, key := range dirs {
		acctDir := filepath.Join(accountsDir, key)
		c := scanV2Account(userData, acctDir, key, devID, up, rep)
		if c != nil {
			if key == activeKey {
				c.Detail += "（当前活跃）"
			}
			out = append(out, *c)
		}
	}
	// userData 根的 maas-provider.enc（备用来源）
	if blob, err := os.ReadFile(filepath.Join(userData, "maas-provider.enc")); err == nil {
		if plain, err := DecryptSafeStorageBlob(blob, up, userData); err == nil {
			if tok := extractTokenFromPlain(plain); tok != "" {
				out = append(out, Credential{
					AccessToken: tok, DeviceID: devID,
					Region: RegionOfToken(tok), UserID: UserIDOfToken(tok),
					Name: "MaaS 提供方", Source: SourceAppV2, Detail: "maas-provider.enc",
				})
			}
		} else {
			rep.note("maas-provider.enc 解密失败（%d 字节）", len(blob))
		}
	}
	return out
}

const (
	SourceAppV2   = "autoclaw-app"
	SourceAppV1   = "autoclaw-app-v1"
	SourceMaasAlt = "autoclaw-maas"
)

// scanV2Account 精确读取单个账号目录的白名单文件。
// v3：不再硬编码 account-credentials.enc —— 真实布局里该文件名会随版本变化
// （实测机器上不存在此文件）。改为动态发现：账号目录顶层全部 *.enc（限 1MB/个），
// 逐个解密并解析；profile 明文只做身份补全。绝不进入 runtime/ 等子目录。
func scanV2Account(userData, acctDir, key, devID string, up Unprotector, rep *ScanReport) *Credential {
	c, notes := ScanAccountDirAny(acctDir, userData, up)
	for _, n := range notes {
		rep.note("accounts/%s：%s", shortKey(key), n)
	}
	if c == nil {
		return nil
	}
	if c.DeviceID == "" {
		c.DeviceID = devID
	}
	if c.Name == "" || c.UserID == "" {
		prof := readAccountProfile(acctDir)
		if c.Name == "" {
			c.Name = orDefault(prof.displayName(), "账号 "+shortKey(key))
		}
		if c.UserID == "" {
			c.UserID = prof.UserID()
		}
	}
	return c
}

// ScanAccountDirAny 单账号目录动态发现：解密顶层全部 *.enc，聚合出一份凭据。
// 返回 (凭据, 诊断注记)；无任何凭据但有 profile 时返回 profile-only 凭据。
// userDataDir 用于 Chrome 式 Local State 兜底路径（可空）。up 可省略（默认 DPAPI）。
func ScanAccountDirAny(acctDir, userDataDir string, up ...Unprotector) (*Credential, []string) {
	var unp Unprotector
	if len(up) > 0 && up[0] != nil {
		unp = up[0]
	} else {
		unp = DPAPIUnprotector()
	}
	var notes []string
	prof := readAccountProfile(acctDir)
	c := &Credential{Name: prof.displayName(), Source: SourceAppV2}
	files := listEncFiles(acctDir)
	if len(files) == 0 {
		files = listEncFiles(filepath.Join(acctDir, "credentials")) // 兼容一层 credentials/ 子目录
	}
	if len(files) == 0 {
		notes = append(notes, "目录内没有 .enc 凭据文件")
	}
	var details []string
	for _, f := range files {
		blob, err := os.ReadFile(f)
		if err != nil {
			notes = append(notes, filepath.Base(f)+" 读取失败："+err.Error())
			continue
		}
		plain, derr := DecryptSafeStorageBlob(blob, unp, userDataDir)
		if derr != nil {
			notes = append(notes, fmt.Sprintf("%s 解密失败（%d 字节）", filepath.Base(f), len(blob)))
			continue
		}
		at, rt, did := ParseCredsJSON(plain)
		if at == "" {
			at = extractTokenFromPlain(plain)
		}
		if at != "" && c.AccessToken == "" {
			c.AccessToken = at
			details = append(details, filepath.Base(f))
		} else if at != "" && isJWT(at) && !isJWT(c.AccessToken) {
			// 后到的文件里有更规范的 JWT：替换
			c.AccessToken = at
			details = append([]string{filepath.Base(f)}, details...)
		}
		if rt != "" && c.RefreshToken == "" && rt != c.AccessToken {
			c.RefreshToken = rt
			details = append(details, filepath.Base(f)+"（refresh）")
		}
		if did != "" && c.DeviceID == "" {
			c.DeviceID = did
		}
	}
	if c.AccessToken != "" || c.RefreshToken != "" {
		c.Detail = strings.Join(firstUnique(details), " + ")
		if c.Detail == "" {
			c.Detail = "*.enc"
		}
		if c.AccessToken != "" {
			c.Region = RegionOfToken(c.AccessToken)
			c.UserID = UserIDOfToken(c.AccessToken)
		}
		if c.UserID == "" && prof.UserID() != "" {
			c.UserID = prof.UserID()
		}
		return c, notes
	}
	if prof.empty() {
		return nil, notes
	}
	return &Credential{Name: prof.displayName(), UserID: prof.UserID(), Source: "autoclaw-profile", Detail: "account-profile.json（凭据不可读）"}, notes
}

// listEncFiles 列出目录顶层全部 .enc 文件（不递归；限 32 个；按名排序保证稳定）。
func listEncFiles(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".enc") {
			continue
		}
		if fi, err := e.Info(); err == nil && fi.Size() > 1<<20 {
			continue // 凭据文件不会超过 1MB，跳过大文件防误入
		}
		out = append(out, filepath.Join(dir, e.Name()))
		if len(out) >= 32 {
			break
		}
	}
	sort.Strings(out)
	return out
}

func firstUnique(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// v2Profile account-profile.json 的明文内容。
type v2Profile struct {
	Product       string `json:"product"`
	NumericUserID any    `json:"numericUserId"`
	AccountID     string `json:"accountId"`
	DisplayName   string `json:"displayName"`
	Phone         string `json:"phone"`
	AccountType   string `json:"accountType"`
}

// UserID 归一化的用户 id（numericUserId / accountId 任一）。
func (p v2Profile) UserID() string {
	if n := anyToString(p.NumericUserID); n != "" {
		return n
	}
	return p.AccountID
}

func (p v2Profile) empty() bool { return p.DisplayName == "" && p.Phone == "" && p.AccountID == "" }

func (p v2Profile) displayName() string {
	if p.DisplayName != "" {
		return p.DisplayName
	}
	if p.Phone != "" {
		return maskPhone(p.Phone)
	}
	return ""
}

func readAccountProfile(acctDir string) v2Profile {
	var rec struct {
		Product string    `json:"product"`
		Profile v2Profile `json:"profile"`
	}
	if readJSONFile(filepath.Join(acctDir, "account-profile.json"), &rec) {
		return rec.Profile
	}
	return v2Profile{}
}

func readActiveKey(userData string) string {
	var rec struct {
		AccountKey string `json:"accountKey"`
	}
	if readJSONFile(filepath.Join(userData, "device", "active-product-account.json"), &rec) {
		return rec.AccountKey
	}
	return ""
}

func readDeviceID(userData string) string {
	var rec struct {
		DeviceID string `json:"deviceId"`
	}
	if readJSONFile(filepath.Join(userData, "device", "device-id.json"), &rec) && rec.DeviceID != "" {
		return rec.DeviceID
	}
	// device_identity.json 兜底
	var di struct {
		DeviceID string `json:"device_id"`
	}
	if readJSONFile(filepath.Join(userData, "device_identity.json"), &di) {
		return di.DeviceID
	}
	return ""
}

// scanV1 扫 1.x 布局：%APPDATA%/autoclaw/auth.json。
func scanV1(userData string, up Unprotector, rep *ScanReport) []Credential {
	authPath := filepath.Join(userData, "auth.json")
	var raw struct {
		DeviceID     string `json:"deviceId"`
		Token        string `json:"token"`
		RefreshToken string `json:"refreshToken"`
		UserInfo     struct {
			ID        any    `json:"id"`
			UserID    string `json:"user_id"`
			UserName  string `json:"user_name"`
			UserPhone string `json:"user_phone"`
		} `json:"userInfo"`
	}
	if !readJSONFile(authPath, &raw) {
		rep.note("auth.json 读取或解析失败：%s", authPath)
		return nil
	}
	if raw.Token == "" {
		rep.note("auth.json 存在但 token 为空（客户端未登录）")
		return nil
	}
	c := &Credential{
		DeviceID: raw.DeviceID,
		Name: orDefault(firstNonEmpty(raw.UserInfo.UserName, maskPhone(raw.UserInfo.UserPhone)),
			"AutoClaw（本机客户端）"),
		Source: SourceAppV1,
		Detail: "auth.json",
	}
	if raw.UserInfo.UserID != "" {
		c.UserID = raw.UserInfo.UserID
	}
	if idStr := anyToString(raw.UserInfo.ID); idStr != "" {
		c.UserID = orDefault(c.UserID, idStr)
	}
	if plain, err := DecryptEncField(raw.Token, up, userData); err == nil {
		c.AccessToken = BareToken(string(plain))
	} else {
		rep.note("auth.json token 解密失败（enc: 字段）")
	}
	if raw.RefreshToken != "" {
		if plain, err := DecryptEncField(raw.RefreshToken, up, userData); err == nil {
			c.RefreshToken = BareToken(string(plain))
		}
	}
	if c.AccessToken == "" && c.RefreshToken == "" {
		return nil
	}
	if c.Region == "" {
		c.Region = RegionOfToken(c.AccessToken)
	}
	if c.UserID == "" && c.AccessToken != "" {
		c.UserID = UserIDOfToken(c.AccessToken)
	}
	return []Credential{*c}
}

// extractTokenFromPlain 从解密后的明文提取 token：
// JSON（accessToken/token/access_token 字段）→ 裸 JWT → Bearer 前缀。
func extractTokenFromPlain(plain []byte) string {
	s := strings.TrimSpace(string(plain))
	if s == "" {
		return ""
	}
	if access, _, _ := ParseCredsJSON(plain); access != "" {
		return access
	}
	if tok := firstJWT(s); tok != "" {
		return tok
	}
	bt := BareToken(s)
	if isJWT(bt) {
		return bt
	}
	return ""
}

// ExtractTokenPlain 供其他包使用的明文 token 提取。
func ExtractTokenPlain(plain []byte) string { return extractTokenFromPlain(plain) }

// ParseCredsJSON 从解密后的 JSON 里提取 (access, refresh, deviceID)。
// 字段名兼容多种命名：accessToken/access_token/token/maasAccessToken 等。
func ParseCredsJSON(plain []byte) (access, refresh, deviceID string) {
	var obj map[string]any
	if json.Unmarshal(plain, &obj) != nil {
		return "", "", ""
	}
	str := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := obj[k].(string); ok {
				if b := BareToken(v); b != "" {
					return b
				}
				if t := strings.TrimSpace(v); t != "" && len(t) < 128 {
					return t
				}
			}
		}
		return ""
	}
	access = str("accessToken", "access_token", "maasAccessToken", "token")
	refresh = str("refreshToken", "refresh_token", "renewToken")
	deviceID = str("deviceId", "device_id")
	// access 优先 JWT；"token" 字段可能是别的值（如设备串）时降级
	if access != "" && !isJWT(access) {
		for _, k := range []string{"accessToken", "access_token", "maasAccessToken"} {
			if v, ok := obj[k].(string); ok && isJWT(BareToken(v)) {
				access = BareToken(v)
				break
			}
		}
	}
	if refresh != "" && refresh == access {
		refresh = ""
	}
	return access, refresh, deviceID
}

// ─── 工具 ───

func dedupeCreds(in []Credential) []Credential {
	seen := map[string]bool{}
	var out []Credential
	for _, c := range in {
		key := c.AccessToken
		if key == "" {
			key = "profile:" + c.UserID + "|" + c.Name
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, c)
	}
	return out
}

func isJWT(s string) bool {
	return strings.HasPrefix(s, "eyJ") && strings.Count(s, ".") >= 2 && len(s) > 40
}

func maskPhone(p string) string {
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

func shortKey(k string) string {
	if len(k) > 8 {
		return k[:8] + "…"
	}
	return k
}

func orDefault(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func anyToString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return jsonNumber(t)
	}
	return ""
}

func jsonNumber(f float64) string {
	if f == float64(int64(f)) {
		b, _ := json.Marshal(int64(f))
		return string(b)
	}
	b, _ := json.Marshal(f)
	return string(b)
}

func firstJWT(s string) string {
	// 简易 JWT 扫描：eyJ 开头、两段以上、无空白
	start := -1
	for i := 0; i <= len(s); i++ {
		c := byte(' ')
		if i < len(s) {
			c = s[i]
		}
		isTok := c == '.' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if isTok && start < 0 {
			start = i
			continue
		}
		if !isTok && start >= 0 {
			cand := s[start:i]
			if isJWT(cand) {
				return cand
			}
			start = -1
		}
	}
	return ""
}
