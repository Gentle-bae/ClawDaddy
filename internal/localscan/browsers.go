package localscan

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// ─── 浏览器与 profile 枚举 ───

// Browser 浏览器定义（User Data 根目录名）。
type Browser struct {
	ID   string // chrome / edge / chromium / brave / vivaldi / opera
	Name string // 展示名
}

// knownBrowsers 支持的 Chromium 系浏览器（按常见度排序）。
var knownBrowsers = []Browser{
	{"chrome", "Chrome"},
	{"edge", "Edge"},
	{"chromium", "Chromium"},
	{"brave", "Brave"},
	{"vivaldi", "Vivaldi"},
	{"opera", "Opera"},
}

// localAppData 取 %LOCALAPPDATA%（或平台对应目录）。
func localAppData() string {
	switch runtime.GOOS {
	case "windows":
		if v := os.Getenv("LOCALAPPDATA"); v != "" {
			return v
		}
		home, _ := os.UserHomeDir()
		return filepath.Join(home, "AppData", "Local")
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

// userDataRoot 浏览器的 User Data 目录。
func userDataRoot(b Browser) string {
	base := localAppData()
	switch runtime.GOOS {
	case "windows":
		switch b.ID {
		case "chrome":
			return filepath.Join(base, "Google", "Chrome", "User Data")
		case "edge":
			return filepath.Join(base, "Microsoft", "Edge", "User Data")
		case "chromium":
			return filepath.Join(base, "Chromium", "User Data")
		case "brave":
			return filepath.Join(base, "BraveSoftware", "Brave-Browser", "User Data")
		case "vivaldi":
			return filepath.Join(base, "Vivaldi", "User Data")
		case "opera":
			return filepath.Join(base, "Opera Software", "Opera Stable")
		}
	case "darwin":
		switch b.ID {
		case "chrome":
			return filepath.Join(base, "Google", "Chrome")
		case "edge":
			return filepath.Join(base, "Microsoft Edge")
		case "chromium":
			return filepath.Join(base, "Chromium")
		case "brave":
			return filepath.Join(base, "BraveSoftware", "Brave-Browser")
		case "vivaldi":
			return filepath.Join(base, "Vivaldi")
		case "opera":
			return filepath.Join(base, "com.operasoftware.Opera")
		}
	default:
		switch b.ID {
		case "chrome":
			return filepath.Join(base, "google-chrome")
		case "edge":
			return filepath.Join(base, "microsoft-edge")
		case "chromium":
			return filepath.Join(base, "chromium")
		case "brave":
			return filepath.Join(base, "BraveSoftware", "Brave-Browser")
		case "vivaldi":
			return filepath.Join(base, "vivaldi")
		case "opera":
			return filepath.Join(base, "opera")
		}
	}
	return ""
}

// listProfiles 枚举 User Data 下的 profile 目录（Default、Profile 1..N、其他变体）。
func listProfiles(root string) []string {
	if root == "" {
		return nil
	}
	st, err := os.Stat(root)
	if err != nil || !st.IsDir() {
		return nil
	}
	var out []string
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		low := strings.ToLower(name)
		if name == "Default" || name == "Profile 1" || strings.HasPrefix(low, "profile ") ||
			low == "profile" {
			out = append(out, name)
		}
	}
	// Default 排最前（最常见的登录位）
	for i, p := range out {
		if strings.EqualFold(p, "Default") && i != 0 {
			out[0], out[i] = out[i], out[0]
			break
		}
	}
	return out
}

// localStorageDir profile 的 Local Storage/leveldb 目录。
func localStorageDir(root, profile string) string {
	return filepath.Join(root, profile, "Local Storage", "leveldb")
}
