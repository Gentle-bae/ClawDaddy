package workbuddy

// ─── ClientPath 版本化候选测试（规范 §2.1-a：D:\Apps\WorkBuddy 实测形态） ───

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func mkExe(t *testing.T, p string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("MZ"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestClientPathVersionedRuntime(t *testing.T) {
	root := t.TempDir()
	// 实测布局：root\WorkBuddy.exe（启动器）+ root\versions\5.12.3\WorkBuddy-app.exe（运行时）
	mkExe(t, filepath.Join(root, "WorkBuddy.exe"))
	mkExe(t, filepath.Join(root, "versions", "5.12.3", "WorkBuddy-app.exe"))
	mkExe(t, filepath.Join(root, "versions", "5.9.0", "WorkBuddy-app.exe"))

	// 1. 自定义路径填启动器 → 自动解析最新版运行时
	want := filepath.Join(root, "versions", "5.12.3", "WorkBuddy-app.exe")
	got := ClientPath(filepath.Join(root, "WorkBuddy.exe"))
	if got != want {
		t.Errorf("启动器解析失败：got %s, want %s", got, want)
	}
	// 2. 自定义路径填安装根目录 → 同样解析
	got = ClientPath(root)
	if got != want {
		t.Errorf("目录解析失败：got %s, want %s", got, want)
	}
	// 3. 自定义路径直接填运行时 → 原样
	got = ClientPath(want)
	if got != want {
		t.Errorf("运行时直填失败：got %s", got)
	}
	// 4. 自定义路径不存在 → 回退默认候选（本机无 → 空）
	if got := ClientPath(filepath.Join(root, "missing.exe")); got != "" {
		// 本测试环境的 LOCALAPPDATA 没有 WorkBuddy 安装；若 CI 环境特殊安装则跳过断言
		t.Logf("回退候选返回 %s（环境相关）", got)
	}
	// 5. 版本比较
	if compareVer("5.12.3", "5.9.0") <= 0 {
		t.Error("5.12.3 应大于 5.9.0")
	}
	if compareVer("2.10", "2.9") <= 0 {
		t.Error("2.10 应大于 2.9")
	}
}

func TestLatestVersionedExeCodeBuddy(t *testing.T) {
	root := t.TempDir()
	mkExe(t, filepath.Join(root, "versions", "2.108.1", "CodeBuddy-app.exe"))
	mkExe(t, filepath.Join(root, "versions", "2.110.0", "CodeBuddy-app.exe"))
	got := latestVersionedExe(root)
	if want := filepath.Join(root, "versions", "2.110.0", "CodeBuddy-app.exe"); got != want {
		t.Errorf("got %s, want %s", got, want)
	}
	if latestVersionedExe(filepath.Join(root, "nope")) != "" {
		t.Error("不存在目录应返回空")
	}
}

func TestSessionToAccountFromPluginLogin(t *testing.T) {
	// 与 workbuddyAuth.js 同构的官方登录会话 → 账号记录
	session := map[string]any{
		"account":  map[string]any{"uid": "u-1", "nickname": "Ace", "phoneNumber": "13800138000", "enterpriseId": "e1"},
		"accounts": []any{map[string]any{"uid": "u-1", "nickname": "Ace"}},
		"auth": map[string]any{
			"accessToken":     mustJWT("https://www.codebuddy.cn", "u-1"),
			"refreshToken":    "ref-1",
			"domain":          "www.codebuddy.cn",
			"expiresAt":       timeNowMsPlus(3600_000),
			"lastRefreshTime": timeNowMsPlus(0),
		},
	}
	rec := SessionToAccount(session)
	if rec == nil {
		t.Fatal("SessionToAccount 返回 nil")
	}
	if rec.Provider != ProviderCN || rec.UID != "u-1" || rec.Name != "Ace" {
		t.Errorf("rec = %+v", rec)
	}
	if rec.Domain != "www.codebuddy.cn" || rec.RefreshToken != "ref-1" {
		t.Errorf("domain=%q refresh=%q", rec.Domain, rec.RefreshToken)
	}
	if rec.Session == nil || rec.Session["account"] == nil {
		t.Error("会话模板缺失（切换客户端登录依赖它）")
	}
	// 仅 token（账号信息未就绪）→ 仍可入库（可签到不可切换）
	rec2 := SessionToAccount(map[string]any{"auth": session["auth"]})
	if rec2 == nil || rec2.Provider != ProviderCN {
		t.Errorf("仅 token 会话应可用：rec2 = %+v", rec2)
	}
	if acc, _ := rec2.Session["account"].(map[string]any); acc != nil {
		t.Error("仅 token 会话不应有 account 模板")
	}
}

// ─── 测试小工具 ───

func mustJWT(iss, sub string) string {
	b64 := func(m map[string]any) string {
		b, _ := json.Marshal(m)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	head := b64(map[string]any{"alg": "RS256", "typ": "JWT"})
	body := b64(map[string]any{"iss": iss, "sub": sub, "exp": time.Now().Add(1 * time.Hour).Unix()})
	return head + "." + body + ".sig"
}

func timeNowMsPlus(d int64) int64 { return time.Now().UnixMilli() + d }
