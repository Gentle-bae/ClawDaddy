package qoder

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
)

func TestStartDeviceLoginPKCE(t *testing.T) {
	dl, err := StartDeviceLogin(RegionIntl)
	if err != nil {
		t.Fatal(err)
	}
	// verifier 长度 = base64url(32B) = 43 字符
	if len(dl.Verifier) != 43 {
		t.Fatalf("verifier 长度应 43：%d", len(dl.Verifier))
	}
	// challenge = base64url(sha256(verifier))
	sum := sha256.Sum256([]byte(dl.Verifier))
	want := base64.RawURLEncoding.EncodeToString(sum[:])
	if !strings.Contains(dl.AuthorizeURL, "challenge="+want) {
		t.Fatalf("challenge 不匹配（PKCE S256）：%s", dl.AuthorizeURL)
	}
	if !strings.Contains(dl.AuthorizeURL, "challenge_method=S256") {
		t.Fatal("缺 challenge_method")
	}
	if !strings.Contains(dl.AuthorizeURL, WebBase(RegionIntl)) {
		t.Fatal("授权页 host 错误")
	}
}

func TestStartDeviceLoginCN(t *testing.T) {
	dl, err := StartDeviceLogin(RegionCN)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(dl.AuthorizeURL, "https://qoder.cn") {
		t.Fatalf("国内版授权页应为 qoder.cn：%s", dl.AuthorizeURL)
	}
}

func TestMsToISO(t *testing.T) {
	if got := msToISO(1.7e12); !strings.HasPrefix(got, "2023-11-14") {
		t.Fatalf("毫秒转 ISO 错误：%q", got)
	}
	if msToISO(0) != "" || msToISO(9e15) != "" {
		t.Fatal("越界应返回空")
	}
}

func TestQuotaParse(t *testing.T) {
	// 验证 quotaPart / dedicatedName 的宽容解析
	m := map[string]any{"total": 100.0, "used": 30.0, "remaining": 70.0}
	p, ok := quotaPart("套餐额度", m, true)
	if !ok || p.Total != 100 || p.Remaining != 70 {
		t.Fatalf("quotaPart 解析错误：%+v ok=%v", p, ok)
	}
}

func TestDedicatedName(t *testing.T) {
	o := map[string]any{
		"displayLabels": []any{
			map[string]any{"dimension": "x", "value": "wrong"},
			map[string]any{"dimension": "title", "valueI18n": map[string]any{"zh-CN": "专属包A"}},
		},
	}
	if dedicatedName(o) != "专属包A" {
		t.Fatalf("dedicatedName 错误：%q", dedicatedName(o))
	}
}

func TestTokenRegex(t *testing.T) {
	tok, _, _ := ScanLocalTokens() // 本机无安装目录，返回空
	if len(tok) != 0 {
		t.Log("本机发现 token（CI 环境不应出现）")
	}
	// 正则本体
	if !tokenRe.MatchString("prefix dt-AbcDefGhiJklMnoPqr suffix") {
		t.Fatal("dt- 正则未命中")
	}
	if !tokenRe.MatchString("pt-AbcDefGhiJklMnoPqr") {
		t.Fatal("pt- 正则未命中")
	}
	if tokenRe.MatchString("notatoken-AbcDefGhiJklMnoPqr") {
		t.Fatal("误命中")
	}
}

func TestIsPAT(t *testing.T) {
	if !IsPAT("pt-AbcDefGhiJklMnoPqr") {
		t.Fatal("IsPAT 应为 true")
	}
	if IsPAT("dt-AbcDefGhiJklMnoPqr") {
		t.Fatal("IsPAT 应为 false")
	}
}
