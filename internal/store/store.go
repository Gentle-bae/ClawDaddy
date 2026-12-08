// Package store 实现 ClawDaddy 的本地数据层。
//
// 设计对齐 CreditDaddy（数据全留本机、原子写、.bak 备份）与 AutoClaw（凭据加密落盘）：
//   - 目录：%APPDATA%/ClawDaddy（回退 ~/.clawdaddy）
//     accounts.json  账号库（token 为加密串，0600）
//     state.json     运行状态（签到日历等）
//     settings.json  应用设置
//     secret.key     非加密平台派生密钥（Windows 上用 DPAPI，不需要此文件）
//     logs/app.log   运行日志
//   - 写入全部 原子写（临时文件 + rename，Windows rename 抖动重试 + 直写兜底）
//   - token 等敏感字段以 "dpapi:v1:..." / "local:v1:..." 前缀加密存储
package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// DataDir 返回数据目录（可被 CLAWDADDY_HOME 环境变量覆盖）。
func DataDir() string {
	if v := strings.TrimSpace(os.Getenv("CLAWDADDY_HOME")); v != "" {
		return v
	}
	if cfg, err := os.UserConfigDir(); err == nil && cfg != "" {
		return filepath.Join(cfg, "ClawDaddy")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".clawdaddy")
}

func Paths() map[string]string {
	d := DataDir()
	return map[string]string{
		"dir":      d,
		"accounts": filepath.Join(d, "accounts.json"),
		"state":    filepath.Join(d, "state.json"),
		"settings": filepath.Join(d, "settings.json"),
		"secret":   filepath.Join(d, "secret.key"),
		"log":      filepath.Join(d, "logs", "app.log"),
	}
}

// EnsureDir 建目录（0700）。
func EnsureDir() error { return os.MkdirAll(DataDir(), 0o700) }

// ─── 原子写 ───

// AtomicWrite 原子写文件：临时文件 + rename，Windows 瞬时占用错误重试后直写兜底。
func AtomicWrite(file string, content []byte) error {
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(file),
		".tmp-"+filepath.Base(file)+"-"+time.Now().Format("150405")+"-"+randHex(4))
	if err := os.WriteFile(tmp, content, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	var lastErr error
	for i := 0; i < 6; i++ {
		if err := os.Rename(tmp, file); err == nil {
			return nil
		} else {
			lastErr = err
			if !isTransient(err) || runtime.GOOS != "windows" {
				break
			}
			time.Sleep(time.Duration(120*(i+1)) * time.Millisecond)
		}
	}
	// 兜底：直写目标（牺牲原子性换可用性，对齐 CreditDaddy store.js）
	data, rerr := os.ReadFile(tmp)
	if rerr == nil {
		if werr := os.WriteFile(file, data, 0o600); werr == nil {
			_ = os.Remove(tmp)
			return nil
		}
	}
	_ = os.Remove(tmp)
	return lastErr
}

func isTransient(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	for _, s := range []string{"Access is denied", "Being used by another process", "denied", "busy"} {
		if strings.Contains(strings.ToLower(msg), strings.ToLower(s)) {
			return true
		}
	}
	return false
}

func randHex(n int) string {
	const hexdigits = "0123456789abcdef"
	b := make([]byte, n)
	if _, err := cryptoRead(b); err != nil {
		for i := range b {
			b[i] = hexdigits[time.Now().UnixNano()%16]
		}
	}
	return hexEncode(b)
}

// ─── JSON 读 ───

func readJSON(file string, fallback any, target any) error {
	data, err := os.ReadFile(file)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil // fallback 保持原值
		}
		return err
	}
	if err := json.Unmarshal(data, target); err != nil {
		// 主文件损坏：尝试 .bak
		bak := file + ".bak"
		if bd, err2 := os.ReadFile(bak); err2 == nil {
			if err3 := json.Unmarshal(bd, target); err3 == nil {
				return nil
			}
		}
		return err
	}
	return nil
}

// backupFile 把当前文件复制为 .bak（存在且非空才备）。
func backupFile(file string) {
	data, err := os.ReadFile(file)
	if err != nil || len(strings.TrimSpace(string(data))) <= 2 {
		return
	}
	_ = AtomicWrite(file+".bak", data)
}

// ─── 时间 ───

// DayKey 业务日（UTC+8 自然日，与 AutoClaw 签到 biz_date 口径一致）。
func DayKey(now time.Time) string {
	return now.In(cst()).Format("2006-01-02")
}

// CST 固定 UTC+8 时区（不依赖系统时区）。
func cst() *time.Location {
	var cstZone = time.FixedZone("CST", 8*3600)
	return cstZone
}

func NowISO() string { return time.Now().In(cst()).Format(time.RFC3339) }
