package webline

// loomy_local.go — Loomy 本机会话路径（UserHash = sha256(username).hex[:12]）。
// Windows: C:\Users\Public\Loomy\<UserHash>\userData\auth-session.json
// 其他:    ~/.config/loomy/userData/auth-session.json

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

func readFileSafe(p string) ([]byte, error) {
	if p == "" {
		return nil, os.ErrNotExist
	}
	return os.ReadFile(p)
}

func loomyLocalPath(username string) string {
	username = strings.TrimSpace(username)
	if username == "" {
		if u := os.Getenv("USERNAME"); u != "" {
			username = u
		} else if u := os.Getenv("USER"); u != "" {
			username = u
		} else {
			username = "unknown"
		}
	}
	sum := sha256.Sum256([]byte(username))
	hash := hex.EncodeToString(sum[:])[:12]
	if runtime.GOOS == "windows" {
		home, err := os.UserHomeDir()
		if err == nil {
			// C:\Users\<user> → C:\Users\Public（用户区与系统区同盘）
			drive := filepath.VolumeName(home)
			if drive == "" {
				drive = "C:"
			}
			return filepath.Join(drive+"\\", "Users", "Public", "Loomy", hash, "userData", "auth-session.json")
		}
		return fmt.Sprintf("C:\\Users\\Public\\Loomy\\%s\\userData\\auth-session.json", hash)
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "loomy", "userData", "auth-session.json")
}
