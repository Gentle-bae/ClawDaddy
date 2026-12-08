package autoclaw

// ─── 动态凭据发现测试：真实机器上 account-credentials.enc 不存在（布局随版本变化），
// 任意命名的 .enc 都必须能解出 token —— 这是 v2 实测反馈的核心修复。 ───

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// mustWriteV2Keys 写出 Local State + 返回可解密的 Unprotector。
func mustWriteV2Keys(t *testing.T) (string, Unprotector) {
	t.Helper()
	key := make([]byte, 32)
	dir := t.TempDir()
	ls := map[string]any{"os_crypt": map[string]any{"encrypted_key": base64Key(key)}}
	b, _ := json.Marshal(ls)
	if err := os.WriteFile(filepath.Join(dir, "Local State"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, fakeUnprotectorFor(key)
}

func TestScanAccountDirAnyArbitraryEncNames(t *testing.T) {
	lsDir, up := mustWriteV2Keys(t)
	acct := t.TempDir()

	// 模拟新布局：主凭据文件名不再是 account-credentials.enc
	secret := []byte(`{"accessToken":"` + testJWT + `","refreshToken":"ref-dyn","deviceId":"dev-001"}`)
	enc := encryptChromeStyle(mustKeyOf(up), secret)
	if err := os.WriteFile(filepath.Join(acct, "auth-bundle-9f2c.enc"), enc, 0o600); err != nil {
		t.Fatal(err)
	}

	c, notes := ScanAccountDirAny(acct, lsDir, up)
	if c == nil {
		t.Fatalf("应解出凭据，notes=%v", notes)
	}
	if c.AccessToken != testJWT {
		t.Fatalf("access token: %q", c.AccessToken)
	}
	if c.RefreshToken != "ref-dyn" {
		t.Fatalf("refresh token: %q", c.RefreshToken)
	}
	if c.DeviceID != "dev-001" {
		t.Fatalf("deviceId: %q", c.DeviceID)
	}
	if want := "auth-bundle-9f2c.enc"; !containsStr(c.Detail, want) {
		t.Fatalf("Detail 应含来源文件名 %s，got %q", want, c.Detail)
	}
}

func TestScanAccountDirAnySplitFiles(t *testing.T) {
	lsDir, up := mustWriteV2Keys(t)
	acct := t.TempDir()
	key := mustKeyOf(up)

	access := encryptChromeStyle(key, []byte(`{"access_token":"`+testJWT+`"}`))
	refresh := encryptChromeStyle(key, []byte(`{"refresh_token":"ref-split"}`))
	_ = os.WriteFile(filepath.Join(acct, "maas-access-token.enc"), access, 0o600)
	_ = os.WriteFile(filepath.Join(acct, "session-renew.enc"), refresh, 0o600)

	c, notes := ScanAccountDirAny(acct, lsDir, up)
	if c == nil {
		t.Fatalf("应聚合两份文件，notes=%v", notes)
	}
	if c.AccessToken != testJWT || c.RefreshToken != "ref-split" {
		t.Fatalf("聚合失败: %q / %q", c.AccessToken, c.RefreshToken)
	}
}

func TestScanAccountDirAnySkipsLargeAndUndecryptable(t *testing.T) {
	lsDir, up := mustWriteV2Keys(t)
	acct := t.TempDir()
	key := mustKeyOf(up)

	// 可解密的正常文件
	good := encryptChromeStyle(key, []byte(`{"accessToken":"`+testJWT+`"}`))
	_ = os.WriteFile(filepath.Join(acct, "credentials.enc"), good, 0o600)
	// 解不开的垃圾文件（不应让整体失败）
	_ = os.WriteFile(filepath.Join(acct, "junk.enc"), []byte("\x01\x02\x03not-a-blob"), 0o600)

	c, notes := ScanAccountDirAny(acct, lsDir, up)
	if c == nil || c.AccessToken != testJWT {
		t.Fatalf("垃圾文件不应影响正常凭据解析: %+v notes=%v", c, notes)
	}
}

func TestParseCredsJSONFieldAliases(t *testing.T) {
	access, refresh, device := ParseCredsJSON([]byte(
		`{"access_token":"` + testJWT + `","refresh_token":"r1","device_id":"d1"}`))
	if access != testJWT || refresh != "r1" || device != "d1" {
		t.Fatalf("snake_case 字段: %q/%q/%q", access, refresh, device)
	}
	// token 字段非 JWT、access_token 为 JWT 时应优先 JWT
	access2, _, _ := ParseCredsJSON([]byte(`{"token":"opaque-session-value-0123456789","accessToken":"` + testJWT + `"}`))
	if access2 != testJWT {
		t.Fatalf("应优先取 accessToken JWT，got %q", access2)
	}
	// refresh == access 时应剔除
	_, r3, _ := ParseCredsJSON([]byte(`{"accessToken":"` + testJWT + `","refreshToken":"` + testJWT + `"}`))
	if r3 != "" {
		t.Fatalf("refresh 与 access 相同应置空，got %q", r3)
	}
}

// ─── helpers ───

func mustKeyOf(up Unprotector) []byte {
	f := up.(fakeUnprotector)
	for k := range f.table {
		return []byte(k)
	}
	return nil
}

func base64Key(key []byte) string {
	// 与真实 Chrome Local State 一致：DPAPI 前缀在 base64 内部
	return base64.StdEncoding.EncodeToString(append([]byte("DPAPI"), key...))
}

func containsStr(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}
