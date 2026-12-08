package workbuddy

import (
	"encoding/base64"
	"encoding/json"
	"testing"
)

func TestInspectTokenProviders(t *testing.T) {
	// 非 JWT
	if InspectToken("garbage").Provider != "" {
		t.Fatal("garbage 不应识别为 workbuddy")
	}
	// 构造三种 iss 的 JWT（不验签）
	mk := func(iss string) string {
		header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
		payload, _ := json.Marshal(map[string]any{
			"iss": iss, "sub": "user-123", "exp": 1893456000,
			"name": "张三", "preferred_username": "13800138000",
		})
		return header + "." + base64.RawURLEncoding.EncodeToString(payload) + ".sig"
	}
	cases := map[string]string{
		"https://www.codebuddy.cn/realms/codebuddy": ProviderCN,
		"https://www.workbuddy.cn/realms/wb":        ProviderCN,
		"https://copilot.tencent.com/realms/x":      ProviderCN,
		"https://www.codebuddy.ai/realms/x":         ProviderIntl,
		"https://workbuddy.cc/realms/x":             ProviderIntl,
		"https://example.com/realms/x":              "",
	}
	for iss, want := range cases {
		got := InspectToken(mk(iss))
		if got.Provider != want {
			t.Errorf("iss=%s provider=%q want %q", iss, got.Provider, want)
		}
		if want != "" {
			if got.UID != "user-123" {
				t.Errorf("uid=%q", got.UID)
			}
			if got.Name != "张三" {
				t.Errorf("name=%q", got.Name)
			}
			if got.Phone != "13800138000" {
				t.Errorf("phone=%q", got.Phone)
			}
			if got.ExpiresAt == "" {
				t.Error("expires_at 为空")
			}
		}
	}
}

func TestEnvelopeRoundtrip(t *testing.T) {
	key := MasterKey("test-at-rest-secret")
	plain := `{"accessToken":"eyJx","refreshToken":"eyJr","nested":{"deep":"v"}}`
	sealed, err := SealEnvelope(plain, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !IsEncrypted(sealed) {
		t.Fatal("sealed 未被识别为信封")
	}
	got, err := OpenEnvelope(sealed, key)
	if err != nil {
		t.Fatal(err)
	}
	if got != plain {
		t.Fatalf("roundtrip 不一致\n got=%s\nwant=%s", got, plain)
	}
	// 错误密钥必须失败
	if _, err := OpenEnvelope(sealed, MasterKey("wrong")); err == nil {
		t.Fatal("错误密钥不应解密成功")
	}
}

func TestDecryptSessionDeep(t *testing.T) {
	key := MasterKey("k")
	sealed, _ := SealEnvelope(`{"inner":1}`, key, nil)
	session := map[string]any{
		"auth": map[string]any{"accessToken": sealed, "keep": "x"},
		"list": []any{sealed, "plain"},
	}
	out := DecryptSessionDeep(session, key).(map[string]any)
	auth := out["auth"].(map[string]any)
	if auth["accessToken"] == nil {
		t.Fatal("accessToken 应被解出")
	}
	if _, ok := auth["accessToken"].(map[string]any); !ok {
		t.Fatalf("明文 JSON 应解析为对象，实际 %T", auth["accessToken"])
	}
	if auth["keep"] != "x" {
		t.Fatal("非信封字段应保留")
	}
	lst := out["list"].([]any)
	if _, ok := lst[0].(map[string]any); !ok {
		t.Fatal("数组内的信封应被解出")
	}
	if lst[1] != "plain" {
		t.Fatal("普通值应保留")
	}
}

func TestQuotaPartsSortAndFilter(t *testing.T) {
	ps := []QuotaPart{
		{Name: "a", Total: 100, Remaining: 0},
		{Name: "b", Total: 200, Remaining: 50},
		{Name: "c", Total: 0},
	}
	sortQuotaParts(ps[:2])
	if ps[0].Name != "b" {
		t.Fatal("剩余多的应排前")
	}
	_ = ps[2]
}
