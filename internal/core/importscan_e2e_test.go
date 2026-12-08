package core

// ─── 本机导入向导端到端测试（模拟真实机器布局：凭据文件名非 account-credentials.enc） ───

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"clawdaddy/internal/autoclaw"
)

func e2eKey(t *testing.T) ([]byte, string) {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	ls := map[string]any{"os_crypt": map[string]any{
		"encrypted_key": base64.StdEncoding.EncodeToString(append([]byte("DPAPI"), key...)),
	}}
	b, _ := json.Marshal(ls)
	return key, string(b)
}

func e2eEncrypt(t *testing.T, key []byte, plain string) []byte {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	out := append([]byte("v10"), nonce...)
	return gcm.Seal(out, nonce, []byte(plain), nil)
}

// e2eUP 假 DPAPI：仅还原被注入的 key（等价 autoclaw 的 fakeUnprotector）。
type e2eUP struct{ key []byte }

func (f e2eUP) Unprotect(data []byte) ([]byte, error) {
	if string(data) == string(f.key) {
		return f.key, nil
	}
	return nil, autoclaw.ErrDPAPIUnavailable
}

// writeAutoClawLikeUserMachine 复刻实测机器形态：
// data-location 重定向后的数据目录，账号目录里凭据文件名不叫 account-credentials.enc。
func writeAutoClawLikeUserMachine(t *testing.T) string {
	t.Helper()
	key, localState := e2eKey(t)
	scanUpOverride = e2eUP{key: key}
	t.Cleanup(func() { scanUpOverride = nil })
	data := t.TempDir()
	if err := os.WriteFile(filepath.Join(data, "Local State"), []byte(localState), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(filepath.Join(data, "device"), 0o700)
	_ = os.WriteFile(filepath.Join(data, "device", "device-id.json"), []byte(`{"deviceId":"dev-e2e-001"}`), 0o600)
	acct := filepath.Join(data, "accounts", "63e84b9afe28b85deb60d62ea218a1898120483bdab1a53705d7725e84560c7c")
	if err := os.MkdirAll(acct, 0o700); err != nil {
		t.Fatal(err)
	}
	secret := `{"accessToken":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOjMyMDMsInNvdXJjZV9pZCI6ImNuIiwicGhvbmUiOiIxMzgxKioqKjM2NTYiLCJpYXQiOjE3NjUxNjAwMDB9.e2e-signature-for-testing-only-not-a-real-credential","refreshToken":"ref-e2e","deviceId":"dev-e2e-001"}`
	if err := os.WriteFile(filepath.Join(acct, "auth-bundle-9f2c.enc"), e2eEncrypt(t, key, secret), 0o600); err != nil {
		t.Fatal(err)
	}
	profile := map[string]any{"product": "autoclaw", "profile": map[string]any{
		"numericUserId": 3203, "displayName": "用户3203", "accountType": "phone",
	}}
	pb, _ := json.Marshal(profile)
	_ = os.WriteFile(filepath.Join(acct, "account-profile.json"), pb, 0o600)
	return data
}

func TestScanLocalDirMatchesOnlyAutoClaw(t *testing.T) {
	svc, _, _ := newTestService(t)
	data := writeAutoClawLikeUserMachine(t)
	prev, err := svc.ScanLocalDir(data)
	if err != nil {
		t.Fatal(err)
	}
	if prev.Found != 1 {
		t.Fatalf("自选目录应只识别 AutoClaw 的 1 个候选，got %d（items=%v notes=%v）", prev.Found, prev.Items, prev.Notes)
	}
	it := prev.Items[0]
	if it.Provider != "autoclaw" || !it.HasToken {
		t.Fatalf("候选线别/凭据异常：%+v", it)
	}
	if it.Label != "用户3203" {
		t.Fatalf("显示名应来自 account-profile.json，got %q", it.Label)
	}
	for _, k := range prev.Kinds {
		if k != "autoclaw" {
			t.Fatalf("目录模式不得混入其他产品线，kinds=%v", prev.Kinds)
		}
	}
}

func TestScanLocalFileEncDirect(t *testing.T) {
	svc, _, _ := newTestService(t)
	data := writeAutoClawLikeUserMachine(t)
	enc := filepath.Join(data, "accounts", "63e84b9afe28b85deb60d62ea218a1898120483bdab1a53705d7725e84560c7c", "auth-bundle-9f2c.enc")
	prev, err := svc.ScanLocalFile(enc, "")
	if err != nil {
		t.Fatal(err)
	}
	if prev.Found != 1 || prev.Items[0].Provider != "autoclaw" {
		t.Fatalf("自选 .enc 文件应解出 1 个 AutoClaw 候选：%+v notes=%v", prev.Items, prev.Notes)
	}
}

func TestScanLocalFileTokenWithProviderHint(t *testing.T) {
	svc, _, _ := newTestService(t)
	dir := t.TempDir()
	tf := filepath.Join(dir, "token.txt")
	_ = os.WriteFile(tf, []byte("Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOjEsInBob25lIjoiMTM4MTIzNDU2NzgiLCJpYXQiOjE3NjUxNjAwMDB9.another-long-signature-for-the-workbuddy-token-file\n"), 0o600)
	prev, err := svc.ScanLocalFile(tf, "workbuddy")
	if err != nil {
		t.Fatal(err)
	}
	if prev.Found != 1 || prev.Items[0].Provider != "workbuddy" {
		t.Fatalf("按产品线提示解析 token 文件失败：%+v", prev.Items)
	}
	if !strings.Contains(prev.Items[0].Detail, "token.txt") {
		t.Fatalf("Detail 应含文件名：%q", prev.Items[0].Detail)
	}
}

func TestScanLocalDirUnknownDir(t *testing.T) {
	svc, _, _ := newTestService(t)
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "无关文件.txt"), []byte("hello"), 0o600)
	prev, err := svc.ScanLocalDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if prev.Found != 0 || len(prev.Notes) == 0 {
		t.Fatalf("无关目录应给 0 候选 + 明确说明，got %d notes=%v", prev.Found, prev.Notes)
	}
}
