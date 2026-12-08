package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testDir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	t.Setenv("CLAWDADDY_HOME", d)
	return d
}

func TestAtomicWriteAndRead(t *testing.T) {
	dir := testDir(t)
	f := filepath.Join(dir, "accounts.json")
	if err := AtomicWrite(f, []byte(`[{"id":"a1"}]`)); err != nil {
		t.Fatal(err)
	}
	var list []map[string]any
	data, _ := os.ReadFile(f)
	if err := json.Unmarshal(data, &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0]["id"] != "a1" {
		t.Fatalf("list = %v", list)
	}
	// 再次写（rename 覆盖路径）
	if err := AtomicWrite(f, []byte(`[{"id":"a2"}]`)); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(f)
	if !strings.Contains(string(data), "a2") {
		t.Fatalf("overwrite failed: %s", data)
	}
	// 不应残留 .tmp 文件
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Fatalf("tmp file leaked: %s", e.Name())
		}
	}
}

func TestOpenAndPersistence(t *testing.T) {
	testDir(t)
	s, err := Open(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PutAccount(Account{ID: "x1", Name: "账号一", Enabled: true, CreatedAt: NowISO()}); err != nil {
		t.Fatal(err)
	}
	if err := s.WithSettings(func(cfg *Settings) { cfg.DailyAt = "08:30" }); err != nil {
		t.Fatal(err)
	}
	s.MarkClaimed("x1", "2026-12-07", 100)

	// 重新打开：数据必须都在
	s2, err := Open(nil)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := s2.FindAccount("x1")
	if !ok || got.Name != "账号一" || !got.Enabled {
		t.Fatalf("account = %+v ok=%v", got, ok)
	}
	if cfg := s2.GetSettings(); cfg.DailyAt != "08:30" {
		t.Fatalf("settings = %+v", cfg)
	}
	if st := s2.GetState(); st.ClaimsByDay["x1"] != "2026-12-07" || st.TotalClaimed != 100 {
		t.Fatalf("state = %+v", st)
	}
}

func TestCorruptFileFallsBackToBak(t *testing.T) {
	testDir(t)
	s, err := Open(nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.PutAccount(Account{ID: "k1", Name: "备份测试"})
	// 触发一次带 .bak 的保存
	_ = s.WithAccounts(func(list []Account) []Account {
		list[0].Name = "第二版"
		return list
	})
	// 检查 .bak 存在
	if _, err := os.Stat(Paths()["accounts"] + ".bak"); err != nil {
		t.Fatalf("bak missing: %v", err)
	}
	// 损坏主文件
	_ = os.WriteFile(Paths()["accounts"], []byte("{corrupt"), 0o600)
	s2, err := Open(nil)
	if err != nil {
		t.Fatalf("open with corrupt file should succeed via .bak: %v", err)
	}
	got, ok := s2.FindAccount("k1")
	if !ok {
		t.Fatal("account lost")
	}
	// .bak 里是第一版“备份测试”
	if got.Name != "备份测试" && got.Name != "第二版" {
		t.Fatalf("name = %s", got.Name)
	}
}

func TestSealOpenText(t *testing.T) {
	testDir(t)
	box, err := newLocalBox(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := SealText(box, "eyJsecret.token.value")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(sealed, prefixLocal) {
		t.Fatalf("sealed = %s", sealed)
	}
	plain, err := OpenText(box, sealed)
	if err != nil || plain != "eyJsecret.token.value" {
		t.Fatalf("open = %s err=%v", plain, err)
	}
	// 空串与明文直通
	if v, _ := OpenText(box, ""); v != "" {
		t.Fatal("empty not passthrough")
	}
	if v, _ := OpenText(box, "plain-token"); v != "plain-token" {
		t.Fatal("plain not passthrough")
	}
	// 篡改密文 → ErrBadCipher
	bad := sealed[:len(sealed)-4] + "0000"
	if _, err := OpenText(box, bad); err == nil {
		t.Fatal("tampered cipher must fail")
	}
}

func TestDayKeyUTC8(t *testing.T) {
	// 2026-12-07 16:00 UTC = 北京时间 2026-12-08 00:00 → 业务日翻到 8 日
	utc := time.Date(2026, 12, 7, 16, 0, 0, 0, time.UTC)
	if d := DayKey(utc); d != "2026-12-08" {
		t.Fatalf("daykey = %s", d)
	}
	// 北京 23:00 = UTC 15:00，业务日仍是 7 日
	bj := time.Date(2026, 12, 7, 15, 0, 0, 0, time.UTC)
	if d := DayKey(bj); d != "2026-12-07" {
		t.Fatalf("daykey = %s", d)
	}
	if d := DayKey(time.Date(2026, 12, 7, 15, 59, 0, 0, time.UTC)); d != "2026-12-07" {
		t.Fatalf("daykey = %s", d)
	}
}

func TestMaskers(t *testing.T) {
	if m := MaskPhone("13812345678"); m != "138****5678" {
		t.Fatalf("mask = %s", m)
	}
	if m := MaskPhone("138****5678"); m != "138****5678" {
		t.Fatalf("mask idempotent = %s", m)
	}
	if m := MaskToken("eyJaaaaabbbbbcccccc.dddd"); m != "eyJaaa...dddd" {
		t.Fatalf("token mask = %s", m)
	}
	if m := MaskToken("short"); m != "***" {
		t.Fatalf("short mask = %s", m)
	}
}

func TestDeleteAccount(t *testing.T) {
	testDir(t)
	s, _ := Open(nil)
	_ = s.PutAccount(Account{ID: "d1"})
	_ = s.PutAccount(Account{ID: "d2"})
	if !s.DeleteAccount("d1") {
		t.Fatal("delete returned false")
	}
	if s.DeleteAccount("d1") {
		t.Fatal("second delete should be false")
	}
	if len(s.GetAccounts()) != 1 {
		t.Fatalf("left = %d", len(s.GetAccounts()))
	}
}
