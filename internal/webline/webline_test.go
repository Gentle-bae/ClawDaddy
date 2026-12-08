package webline

import (
	"strings"
	"testing"
)

func TestCSTToISO(t *testing.T) {
	got := cstToISO("2026-12-08 12:00:00")
	if !strings.HasPrefix(got, "2026-12-08T04:00") {
		t.Fatalf("UTC+8 → UTC 转换错误：%q", got)
	}
	if cstToISO("") != "" {
		t.Fatal("空串应返回空")
	}
}

func TestParseRiverBalance(t *testing.T) {
	m := map[string]any{"data": map[string]any{"balance_usd": 25.456}}
	v, err := parseRiverBalance(m)
	if err != nil {
		t.Fatal(err)
	}
	if v != 25.46 {
		t.Fatalf("余额应 25.46：%v", v)
	}
	// 兼容顶层 balance（注意 map 里必须传 float64，与 json.Unmarshal 同型）
	m2 := map[string]any{"balance": 10.0}
	if v2, err2 := parseRiverBalance(m2); err2 != nil || v2 != 10 {
		t.Fatalf("顶层 balance 解析错误：%v %v", v2, err2)
	}
	// 全缺失报错
	if _, err := parseRiverBalance(map[string]any{"foo": 1}); err == nil {
		t.Fatal("无余额字段应报错")
	}
}

func TestMirWindowName(t *testing.T) {
	if windowName("5h") != "5 小时窗口" || windowName("7d") != "7 天全局窗口" {
		t.Fatal("窗口名词典错误")
	}
}

func TestAuthDead(t *testing.T) {
	if !AuthDead(&APIError{Status: 401, Msg: "x"}) {
		t.Fatal("401 应视为会话失效")
	}
	if !AuthDead(&APIError{Status: 403, Msg: "x"}) {
		t.Fatal("403 应视为会话失效")
	}
	if AuthDead(&APIError{Status: 500, Msg: "x"}) {
		t.Fatal("500 不应视为会话失效")
	}
}

func TestContentMD5(t *testing.T) {
	if contentMD5("") != "" {
		t.Fatal("空 body 的 MD5 应为空串")
	}
}

func TestEscapedPath(t *testing.T) {
	// 普通 path 不变
	if escapedPath("/login/phone/sendMsgCode") != "/login/phone/sendMsgCode" {
		t.Fatalf("普通路径不应变形：%q", escapedPath("/login/phone/sendMsgCode"))
	}
}

func TestLoomyBody(t *testing.T) {
	b := loomyBody(map[string]any{"session": "abc"})
	if !strings.Contains(b, `"appid":"GM3LOOMY"`) || !strings.Contains(b, `"session":"abc"`) {
		t.Fatalf("loomyBody 结构错误：%s", b)
	}
}

func TestFnumStr(t *testing.T) {
	if fnumStr(100) != "100" || fnumStr(0.5) == "" {
		t.Fatal("fnumStr 错误")
	}
}
