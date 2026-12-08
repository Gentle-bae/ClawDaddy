// Package autoclaw 负责 AutoClaw 桌面端（Electron）本机登录态的定位、解密与解析。
//
// 只读纪律：绝不写 AutoClaw 客户端文件（客户端运行中退出时会用内存登录覆盖文件，
// 写回去只会制造不一致）。所有凭据只在本机进程内流转，不落日志、不出本机。
//
// 数据布局（本机实测口径，CreditDaddy 同款）：
//
//	2.x（AutoClaw-official）：
//	  %APPDATA%\AutoClaw-official\data-location.json
//	      {"version":1,"path":"D:\\Apps\\AutoClawData"}   ← 整个 userData 可被重定向
//	  <userData>\device\active-product-account.json  { accountKey: <32-80 hex> }
//	  <userData>\accounts\<accountKey>\account-profile.json    明文（昵称/手机号掩码/uid）
//	  <userData>\accounts\<accountKey>\account-credentials.enc safeStorage 密文
//	      解出 JSON { accessToken, refreshToken }
//	  <userData>\accounts\<accountKey>\maas-access-token.enc   safeStorage 密文（备选来源）
//	  <userData>\device\device-id.json                          { deviceId }
//	1.x（autoclaw）：
//	  %APPDATA%\autoclaw\auth.json
//	      { deviceId, token:"enc:<b64>", refreshToken:"enc:<b64>", userInfo:{...} }
//	      enc: 去前缀 → base64 → "v10" + nonce(12) + AES-256-GCM + tag(16)，
//	      密钥来自同目录 Local State 的 os_crypt.encrypted_key（DPAPI 包裹）。
//
// 2.x 的 *.enc 是裸 safeStorage blob（文件头即字节 "v10" + DPAPI blob，无需 base64）。
package autoclaw

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// ErrNotFound userData 不存在或未登录。
var ErrNotFound = errors.New("未找到 AutoClaw 桌面端登录态")

// DataLocation 2.x data-location.json 内容。
type DataLocation struct {
	Version int    `json:"version"`
	Path    string `json:"path"`
}

// Located 定位结果。
type Located struct {
	UserData    string // 实际 userData 目录（重定向后）
	LauncherDir string // %APPDATA%\AutoClaw-official（重定向指针所在）
	Redirected  bool   // 是否被 data-location.json 重定向
	Layout      string // "v2" / "v1" / ""
}

// roamingDir 返回 %APPDATA%（或对应平台的漫游配置目录）。
func roamingDir() string {
	switch runtime.GOOS {
	case "windows":
		if v := os.Getenv("APPDATA"); v != "" {
			return v
		}
		home, _ := os.UserHomeDir()
		return filepath.Join(home, "AppData", "Roaming")
	case "darwin":
		home, _ := os.UserHomeDir()
		return filepath.Join(home, "Library", "Application Support")
	default:
		if v := os.Getenv("XDG_CONFIG_HOME"); v != "" {
			return v
		}
		home, _ := os.UserHomeDir()
		return filepath.Join(home, ".config")
	}
}

// locateLauncher 定位 2.x 启动器目录（AutoClaw-official），带候选名兜底。
func locateLauncher() string {
	base := roamingDir()
	candidates := []string{
		filepath.Join(base, "AutoClaw-official"),
		filepath.Join(base, "AutoClaw"),
		filepath.Join(base, "autoclaw-official"),
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && st.IsDir() {
			return c
		}
	}
	return ""
}

// resolveUserData 处理 data-location.json 重定向。
// AutoClaw 2.x 允许把整个 userData 搬到任意盘（如 D:\Apps\AutoClawData）；
// 指针文件是 <launcher>\data-location.json {"version":1,"path":...}。
func resolveUserData(launcher string) (string, bool) {
	raw, err := os.ReadFile(filepath.Join(launcher, "data-location.json"))
	if err != nil {
		return launcher, false
	}
	var dl DataLocation
	if err := json.Unmarshal(raw, &dl); err != nil {
		return launcher, false
	}
	p := strings.TrimSpace(dl.Path)
	if p == "" {
		return launcher, false
	}
	if st, err := os.Stat(p); err == nil && st.IsDir() {
		return p, true
	}
	// 重定向目标不可达：回退 launcher 本身（部分实现是"复制后保留指针"）
	return launcher, false
}

// Locate 定位 AutoClaw 桌面端数据。返回 layout：
//   - v2：AutoClaw-official 布局（accounts/<key>/...）
//   - v1：%APPDATA%/autoclaw/auth.json 布局
//   - "": 未找到
func Locate() *Located {
	out := &Located{}
	// 1. 2.x 启动器目录
	if launcher := locateLauncher(); launcher != "" {
		ud, redirected := resolveUserData(launcher)
		out.LauncherDir = launcher
		out.UserData = ud
		out.Redirected = redirected
		if isV2Layout(ud) {
			out.Layout = "v2"
			return out
		}
	}
	// 2. 1.x auth.json（%APPDATA%/autoclaw/auth.json）
	v1 := filepath.Join(roamingDir(), "autoclaw", "auth.json")
	if _, err := os.Stat(v1); err == nil {
		if out.UserData == "" {
			out.UserData = filepath.Dir(v1)
		}
		out.Layout = "v1"
		return out
	}
	if out.UserData == "" {
		return nil
	}
	return out
}

// isV2Layout 判断目录是否为 2.x 布局（active-product-account.json 或 accounts/ 下有凭据）。
func isV2Layout(userData string) bool {
	if userData == "" {
		return false
	}
	if _, err := os.Stat(filepath.Join(userData, "device", "active-product-account.json")); err == nil {
		return true
	}
	// 无 active 指针也可能有多账号目录（active 未写时兜底）
	entries, err := os.ReadDir(filepath.Join(userData, "accounts"))
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.IsDir() {
			return true
		}
	}
	return false
}

// readJSONFile 读并解析 JSON 文件（失败回零值）。
func readJSONFile(path string, v any) bool {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return json.Unmarshal(raw, v) == nil
}
