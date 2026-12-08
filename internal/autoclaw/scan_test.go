package autoclaw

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
)

// ─── 测试基础设施 ───

// fakeUnprotector 测试用 DPAPI 替身：直接返回预置明文（按密文哈希查表）。
type fakeUnprotector struct{ table map[string][]byte }

func (f fakeUnprotector) Unprotect(data []byte) ([]byte, error) {
	if p, ok := f.table[string(data)]; ok {
		return p, nil
	}
	return nil, ErrBadBlob
}

// fakeUnprotectorFor 返回假 DPAPI：对 key 本身原样返回（localStateKey 会先剥 "DPAPI"
// 前缀再调 Unprotect，所以表键是裸 key）。
func fakeUnprotectorFor(key []byte) Unprotector {
	return fakeUnprotector{table: map[string][]byte{string(key): key}}
}
func encryptChromeStyle(key, plain []byte) []byte {
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, 12)
	_, _ = rand.Read(nonce)
	out := append([]byte("v10"), nonce...)
	return gcm.Seal(out, nonce, plain, nil)
}

// writeTestV2Layout 构造 2.x userData fixture（含重定向）。
// 返回真实 userData 目录。
func writeTestV2Layout(t *testing.T, fakeKey []byte, accessToken, refreshToken string) string {
	t.Helper()
	launcher := t.TempDir()
	realData := t.TempDir()

	// data-location.json 重定向指针
	if err := os.WriteFile(filepath.Join(launcher, "data-location.json"),
		[]byte(`{"version":1,"path":`+jsonStr(realData)+`}`), 0o600); err != nil {
		t.Fatal(err)
	}

	key := "a1b2c3d4e5f60718293a4b5c6d7e8f90"
	credsJSON, _ := json.Marshal(map[string]string{"accessToken": accessToken, "refreshToken": refreshToken})
	encBlob := encryptChromeStyle(fakeKey, credsJSON)
	// Local State（AES-GCM 兜底路径的密钥来源；DPAPI 主路径由 fake 表承担）
	ls := map[string]any{"os_crypt": map[string]any{
		"encrypted_key": base64.StdEncoding.EncodeToString(append([]byte("DPAPI"), fakeKey...)),
	}}
	lb, _ := json.Marshal(ls)
	_ = os.WriteFile(filepath.Join(realData, "Local State"), lb, 0o600)
	if err := os.MkdirAll(filepath.Join(realData, "accounts", key), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realData, "accounts", key, "account-credentials.enc"), encBlob, 0o600); err != nil {
		t.Fatal(err)
	}
	// 明文 profile
	profile := map[string]any{
		"product": "autoclaw",
		"profile": map[string]any{
			"numericUserId": 123456, "accountId": "acc-001",
			"displayName": "测试昵称", "phone": "131****3656", "accountType": "phone",
		},
	}
	pb, _ := json.Marshal(profile)
	if err := os.WriteFile(filepath.Join(realData, "accounts", key, "account-profile.json"), pb, 0o600); err != nil {
		t.Fatal(err)
	}
	// device 指针与设备 id
	if err := os.MkdirAll(filepath.Join(realData, "device"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realData, "device", "active-product-account.json"),
		[]byte(`{"accountKey":"`+key+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realData, "device", "device-id.json"),
		[]byte(`{"deviceId":"`+strings.Repeat("ab", 32)+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// runtime 噪音（白名单扫描必须无视这些）
	if err := os.MkdirAll(filepath.Join(realData, "accounts", key, "runtime", "artifacts"), 0o700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		_ = os.WriteFile(filepath.Join(realData, "accounts", key, "runtime", "artifacts",
			string(rune('a'+i))+".bin"), []byte("noise eyJhbGciOiJIUzI1NiJ9.eyJmYWtlIjoxfQ.faketoken"), 0o600)
	}
	return realData
}

func jsonStr(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// ─── 定位测试 ───

func TestLocateHandlesRedirect(t *testing.T) {
	fakeKey := make([]byte, 32)
	realData := writeTestV2Layout(t, fakeKey, "tok", "ref")
	// 找 launcher 目录（t.TempDir 的父链不稳定，改为直接构造一遍）
	launcher := filepath.Join(t.TempDir(), "AutoClaw-official")
	_ = os.MkdirAll(launcher, 0o700)
	if err := os.WriteFile(filepath.Join(launcher, "data-location.json"),
		[]byte(`{"version":1,"path":`+jsonStr(realData)+`}`), 0o600); err != nil {
		t.Fatal(err)
	}
	ud, redirected := resolveUserData(launcher)
	if !redirected || ud != realData {
		t.Fatalf("重定向解析失败: got %v redirected=%v", ud, redirected)
	}
	if !isV2Layout(ud) {
		t.Fatal("重定向后的目录应识别为 v2 布局")
	}
}

func TestLocateFallbackWhenRedirectTargetMissing(t *testing.T) {
	launcher := t.TempDir()
	_ = os.WriteFile(filepath.Join(launcher, "data-location.json"),
		[]byte(`{"version":1,"path":"Z:\\gone\\away"}`), 0o600)
	ud, redirected := resolveUserData(launcher)
	if redirected || ud != launcher {
		t.Fatalf("目标不可达应回退 launcher: got %v redirected=%v", ud, redirected)
	}
}

// ─── 解密测试 ───

func TestStripV10Prefix(t *testing.T) {
	blob := append([]byte("v10"), []byte("DPAPI-BODY")...)
	body, ok := StripV10Prefix(blob)
	if !ok || string(body) != "DPAPI-BODY" {
		t.Fatalf("v10 前缀剥离失败: ok=%v body=%q", ok, body)
	}
	// 无前缀原样返回
	b2, ok2 := StripV10Prefix([]byte("plain"))
	if ok2 || string(b2) != "plain" {
		t.Fatal("无前缀时不应剥离")
	}
}

func TestDecryptSafeStorageBlobDPAPIPath(t *testing.T) {
	// 模拟 Electron safeStorage：v10 + DPAPI blob（fake 表查询）
	secret := []byte(`{"accessToken":"a","refreshToken":"b"}`)
	dpapiBody := []byte("FAKE-DPAPI-BODY")
	up := fakeUnprotector{table: map[string][]byte{string(dpapiBody): secret}}
	blob := append([]byte("v10"), dpapiBody...)
	got, err := DecryptSafeStorageBlob(blob, up, "")
	if err != nil || string(got) != string(secret) {
		t.Fatalf("DPAPI 路径失败: err=%v got=%q", err, got)
	}
}

func TestDecryptSafeStorageBlobAESGCMPath(t *testing.T) {
	key := make([]byte, 32)
	secret := []byte(`{"accessToken":"tok123","refreshToken":"ref456"}`)
	blob := encryptChromeStyle(key, secret)
	// DPAPI 不可用（fake 空）→ 走 Local State AES-GCM
	dir := t.TempDir()
	encKey := append([]byte("DPAPI"), key...)
	ls := map[string]any{"os_crypt": map[string]any{"encrypted_key": base64.StdEncoding.EncodeToString(encKey)}}
	lb, _ := json.Marshal(ls)
	if err := os.WriteFile(filepath.Join(dir, "Local State"), lb, 0o600); err != nil {
		t.Fatal(err)
	}
	up := fakeUnprotectorFor(key) // DPAPI 仅对 encrypted_key 有效
	got, err := DecryptSafeStorageBlob(blob, up, dir)
	if err != nil || !strings.Contains(string(got), "tok123") {
		t.Fatalf("AES-GCM 兜底失败: err=%v got=%q", err, got)
	}
}

func TestDecryptEncField(t *testing.T) {
	key := make([]byte, 32)
	secret := []byte("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOjEsInNvdXJjZV9pZCI6ImFnZW50LWNuIn0.c2lnbmF0dXJlLXN0cmluZw")
	blob := encryptChromeStyle(key, secret)
	val := "enc:" + base64.StdEncoding.EncodeToString(blob)
	dir := t.TempDir()
	ls := map[string]any{"os_crypt": map[string]any{"encrypted_key": base64.StdEncoding.EncodeToString(append([]byte("DPAPI"), key...))}}
	lb, _ := json.Marshal(ls)
	_ = os.WriteFile(filepath.Join(dir, "Local State"), lb, 0o600)
	up := fakeUnprotectorFor(key)
	got, err := DecryptEncField(val, up, dir)
	if err != nil || !isJWT(string(got)) {
		t.Fatalf("enc: 字段解密失败: err=%v got=%q", err, got)
	}
}

// ─── JWT 测试 ───

const testJWT = "eyJhbGciOiJIUzI1NiJ9.eyJzb3VyY2VfaWQiOiJhZ2VudC1jbiIsInVzZXJfaWQiOjk5OSwiZGV2aWNlX2lkIjoiZGV2LTEiLCJleHAiOjE5MDAwMDAwMDB9.ignored"

func TestJWTRegionAndClaims(t *testing.T) {
	if RegionOfToken(testJWT) != "cn" {
		t.Fatalf("agent 前缀应为 cn, got %q", RegionOfToken(testJWT))
	}
	if UserIDOfToken(testJWT) != "999" {
		t.Fatalf("user_id 提取失败: %q", UserIDOfToken(testJWT))
	}
	if DeviceIDOfToken(testJWT) != "dev-1" {
		t.Fatal("device_id 提取失败")
	}
	if ExpiresAtSec(testJWT) != 1900000000 {
		t.Fatal("exp 提取失败")
	}
	if RegionOfToken("eyJhbGciOiJIUzI1NiJ9.eyJzb3VyY2VfaWQiOiJ3ZWIifQ.x") != "intl" {
		t.Fatal("非 agent 前缀应为 intl")
	}
	if RegionOfToken("not-a-jwt") != "" {
		t.Fatal("非 JWT 应返回空")
	}
}

func TestBareToken(t *testing.T) {
	cases := map[string]string{
		`"Bearer eyJabc.def.ghi"`:  "eyJabc.def.ghi",
		"Bearer Bearer eyJx.y.z":   "eyJx.y.z",
		"  token=eyJk.e.f; path=/": "eyJk.e.f",
		"eyJk.e.f":                 "eyJk.e.f",
	}
	for in, want := range cases {
		if got := BareToken(in); got != want {
			t.Fatalf("BareToken(%q)=%q want %q", in, got, want)
		}
	}
}

// ─── 扫描测试（核心：v1 失败根因的回归） ───

func TestScanV2LayoutWithRedirect(t *testing.T) {
	key := make([]byte, 32)
	realData := writeTestV2Layout(t, key, testJWT, "ref-token")
	// 直接扫 realData（跳过 Locate 的全局目录依赖）
	rep := &ScanReport{}
	creds := scanV2(realData, fakeUnprotectorFor(key), rep)
	if len(creds) != 1 {
		t.Fatalf("应恰好发现 1 个账号，got %d（notes=%v）", len(creds), rep.Notes)
	}
	c := creds[0]
	if c.AccessToken != testJWT {
		t.Fatalf("access token 不匹配: %q", c.AccessToken)
	}
	if c.RefreshToken != "ref-token" {
		t.Fatalf("refresh token 不匹配: %q", c.RefreshToken)
	}
	if c.Name != "测试昵称" {
		t.Fatalf("昵称提取失败: %q", c.Name)
	}
	if c.DeviceID != strings.Repeat("ab", 32) {
		t.Fatalf("device_id 提取失败: %q", c.DeviceID)
	}
	if c.Region != "cn" {
		t.Fatalf("region 判定失败: %q", c.Region)
	}
	// runtime 噪音没有被当成凭据（白名单纪律）
	for _, n := range rep.Notes {
		if strings.Contains(n, "noise") {
			t.Fatal("runtime 噪音不应出现在报告")
		}
	}
}

func TestScanV2MultiAccount(t *testing.T) {
	key := make([]byte, 32)
	realData := writeTestV2Layout(t, key, testJWT, "ref-token")
	// 追加第二个账号目录
	key2 := "ffffffffffffffffffffffffffffffff"
	secret := []byte(`{"accessToken":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOjJ9.sig","refreshToken":"r2"}`)
	enc := encryptChromeStyle(key, secret)
	_ = os.MkdirAll(filepath.Join(realData, "accounts", key2), 0o700)
	_ = os.WriteFile(filepath.Join(realData, "accounts", key2, "account-credentials.enc"), enc, 0o600)
	rep := &ScanReport{}
	creds := scanV2(realData, fakeUnprotectorFor(key), rep)
	if len(creds) != 2 {
		t.Fatalf("应发现 2 个账号（多账号收割），got %d", len(creds))
	}
}

func TestScanV1Layout(t *testing.T) {
	key := make([]byte, 32)
	dir := t.TempDir()
	tokBlob := encryptChromeStyle(key, []byte(testJWT))
	refBlob := encryptChromeStyle(key, []byte("ref-xyz"))
	auth := map[string]any{
		"deviceId":     strings.Repeat("cd", 32),
		"token":        "enc:" + base64.StdEncoding.EncodeToString(tokBlob),
		"refreshToken": "enc:" + base64.StdEncoding.EncodeToString(refBlob),
		"userInfo": map[string]any{
			"id": 42, "user_id": "u-42", "user_name": "一号机", "user_phone": "131****3656",
		},
	}
	ab, _ := json.Marshal(auth)
	_ = os.WriteFile(filepath.Join(dir, "auth.json"), ab, 0o600)
	ls := map[string]any{"os_crypt": map[string]any{"encrypted_key": base64.StdEncoding.EncodeToString(append([]byte("DPAPI"), key...))}}
	lb, _ := json.Marshal(ls)
	_ = os.WriteFile(filepath.Join(dir, "Local State"), lb, 0o600)

	rep := &ScanReport{}
	creds := scanV1(dir, fakeUnprotectorFor(key), rep)
	if len(creds) != 1 {
		t.Fatalf("v1 布局应解出 1 个凭据，got %d notes=%v", len(creds), rep.Notes)
	}
	c := creds[0]
	if c.AccessToken != testJWT || c.RefreshToken != "ref-xyz" {
		t.Fatalf("v1 token 解密失败: %q / %q", c.AccessToken, c.RefreshToken)
	}
	if c.Name != "一号机" {
		t.Fatalf("v1 昵称: %q", c.Name)
	}
	if c.DeviceID != strings.Repeat("cd", 32) {
		t.Fatalf("v1 deviceId: %q", c.DeviceID)
	}
}

func TestScanV1NotLoggedIn(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "auth.json"), []byte(`{"deviceId":"x","token":""}`), 0o600)
	rep := &ScanReport{}
	creds := scanV1(dir, fakeUnprotectorFor(make([]byte, 32)), rep)
	if len(creds) != 0 {
		t.Fatal("未登录（token 空）应返回 0 凭据")
	}
}

func TestDedupeCreds(t *testing.T) {
	in := []Credential{
		{AccessToken: "tok-a", Detail: "a"},
		{AccessToken: "tok-a", Detail: "b"}, // 重复
		{AccessToken: "tok-b", Detail: "c"},
	}
	out := dedupeCreds(in)
	if len(out) != 2 {
		t.Fatalf("去重后应 2 条，got %d", len(out))
	}
}

func TestExtractTokenFromPlain(t *testing.T) {
	if got := extractTokenFromPlain([]byte(`{"accessToken":"` + testJWT + `"}`)); got != testJWT {
		t.Fatalf("JSON 形态失败: %q", got)
	}
	if got := extractTokenFromPlain([]byte("Bearer " + testJWT)); got != testJWT {
		t.Fatalf("Bearer 形态失败: %q", got)
	}
	if got := extractTokenFromPlain([]byte(testJWT)); got != testJWT {
		t.Fatalf("裸 JWT 失败: %q", got)
	}
	if got := extractTokenFromPlain([]byte("random noise")); got != "" {
		t.Fatalf("噪声应返回空: %q", got)
	}
}
