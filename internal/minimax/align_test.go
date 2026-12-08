package minimax

// ─── 刷新前对齐测试（规范 §2.6：UID 归属校验防链顶掉） ───

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func writeAuthJSON(t *testing.T, records map[string]any) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "auth", "prod", "cn", "mcode-public", "auth.json")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{"records": records})
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MINIMAX_HOME", dir) // AuthPath = MINIMAX_HOME/auth/prod/cn/mcode-public/auth.json
	return p
}

func TestAlignFromLocalUIDMismatch(t *testing.T) {
	// 本机 record 属于另一个账号（subject=alice），调用方 uid=bob → 必须跳过对齐
	writeAuthJSON(t, map[string]any{
		"key-a": map[string]any{
			"accessToken": "at-alice", "refreshToken": "rt-alice",
			"subject": "alice", "generation": 5,
		},
	})
	al := AlignFromLocal("bob", "rt-old", "key-a")
	if al.Changed {
		t.Fatalf("UID 不匹配绝不能对齐（会拿别人的链刷，互相作废）：al=%+v", al)
	}
	if al.Skipped == "" {
		t.Error("应给出跳过原因")
	}
	// UID 匹配 → 对齐成功
	al2 := AlignFromLocal("alice", "rt-old", "key-a")
	if !al2.Changed || al2.RefreshToken != "rt-alice" {
		t.Errorf("UID 匹配应对齐：al2=%+v", al2)
	}
}

func TestAlignFromLocalRecordKeyMismatch(t *testing.T) {
	writeAuthJSON(t, map[string]any{
		"key-a": map[string]any{"accessToken": "at", "refreshToken": "rt", "subject": "s", "generation": 9},
	})
	al := AlignFromLocal("s", "rt-old", "key-other")
	if al.Changed {
		t.Error("recordKey 不匹配（本机当前登录的是别的账号）必须跳过")
	}
}

func TestAlignFromLocalNoKey(t *testing.T) {
	al := AlignFromLocal("u", "rt-old", "")
	if al.Changed || al.Skipped == "" {
		t.Error("无 authRecordKey（独立链）应跳过")
	}
}
