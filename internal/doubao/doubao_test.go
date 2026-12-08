package doubao

import "testing"

func TestDerivedIdsStableAndDistinct(t *testing.T) {
	a := commonParams("u1")
	b := commonParams("u1")
	if a.Get("web_id") != b.Get("web_id") || a.Get("tea_uuid") != b.Get("tea_uuid") {
		t.Fatal("同 uid 必须恒定")
	}
	c := commonParams("u2")
	if a.Get("web_id") == c.Get("web_id") {
		t.Fatal("不同 uid 必须互异")
	}
	if len(a.Get("web_id")) != 10 {
		t.Fatalf("web_id 应 10 位（76+8 位派生数字）: %q", a.Get("web_id"))
	}
	if len(a.Get("tea_uuid")) != 16 {
		t.Fatalf("tea_uuid 应 16 位: %q", a.Get("tea_uuid"))
	}
}

func TestAnonFallback(t *testing.T) {
	a := commonParams("")
	b := commonParams("anonymous")
	if a.Get("web_id") != b.Get("web_id") {
		t.Fatal("空 uid 应落到 anonymous 种子")
	}
}
