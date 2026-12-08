package localscan

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ─── fixture 构造：手工编码 LevelDB WAL ───

// batchRecord 编码一个 WriteBatch：seq(8) + count(4) + [PUT k v]。
func batchRecord(ops ...[2][]byte) []byte {
	out := make([]byte, 12)
	binary.LittleEndian.PutUint64(out[0:8], 1) // seq
	binary.LittleEndian.PutUint32(out[8:12], uint32(len(ops)))
	for _, op := range ops {
		out = append(out, 1) // PUT
		var l [10]byte
		n := binary.PutUvarint(l[:], uint64(len(op[0])))
		out = append(out, l[:n]...)
		out = append(out, op[0]...)
		n = binary.PutUvarint(l[:], uint64(len(op[1])))
		out = append(out, l[:n]...)
		out = append(out, op[1]...)
	}
	return out
}

// frameRecord 按 32KB 块写 record 头（checksum 全零即可——解析器不校验 CRC）。
func frameRecord(payload []byte) []byte {
	var out []byte
	var hdr [7]byte
	binary.LittleEndian.PutUint16(hdr[4:6], uint16(len(payload)))
	hdr[6] = 1 // FULL
	out = append(out, hdr[:]...)
	out = append(out, payload...)
	return out
}

func makeWAL(entries ...[2][]byte) []byte {
	return frameRecord(batchRecord(entries...))
}

const (
	testToken   = "eyJhbGciOiJIUzI1NiJ9.eyJzb3VyY2VfaWQiOiJhZ2VudC1jbiIsInVzZXJfaWQiOjEyMzQ1Njc4OSwiZXhwIjoxOTAwMDAwMDAwfQ.Qf4KqSIGNATURE-STRING-PLACEHOLDER123"
	testRefresh = "eyJhbGciOiJIUzI1NiJ9.eyJzb3VyY2VfaWQiOiJhZ2VudC1jbiIsInR5cGUiOiJyZWZyZXNoIn0.ANOTHER-SIGNATURE-PLACEHOLDER-456"
)

func internalKey(origin, key string) []byte {
	// user key = "_<origin>\x00\x01<key>"，internal key 再补 8 字节 trailer
	user := append([]byte("_"+origin+"\x00\x01"), key...)
	return append(user, []byte("12345678")...)
}

// ─── WAL 解析测试 ───

func TestParseLogExtractsLocalStorageKV(t *testing.T) {
	batch := batchRecord(
		[2][]byte{internalKey("https://autoglm.zhipuai.cn", "autoglm/token"), []byte(`"Bearer ` + testToken + `"`)},
		[2][]byte{internalKey("https://autoglm.zhipuai.cn", "autoglm/refreshToken"), []byte(`"` + testRefresh + `"`)},
		[2][]byte{internalKey("https://autoglm.zhipuai.cn", "autoglm/deviceId"), []byte(`"device-uuid-1"`)},
		[2][]byte{internalKey("https://example.com", "some/other"), []byte("unrelated")},
	)
	// 长度超 65535 时不合法，这里 payload 很小，OK
	wal := makeWAL()
	_ = wal
	// 手动组帧（batch 可能 > 0xFFFF 不至于，直接 FULL 帧）
	var fhdr [7]byte
	binary.LittleEndian.PutUint16(fhdr[4:6], uint16(len(batch)))
	fhdr[6] = 1
	data := append(fhdr[:], batch...)

	recs := parseLog(data)
	if len(recs) != 4 {
		t.Fatalf("应解析出 4 条记录，got %d", len(recs))
	}
	hits := parseLogHits(data, "000003.log")
	if len(hits) != 3 {
		t.Fatalf("应命中 3 条 AutoClaw 记录，got %d", len(hits))
	}
	var tok, ref, dev bool
	for _, h := range hits {
		switch {
		case h.Token != "":
			tok = true
			if h.Token != testToken {
				t.Fatalf("token 提取错误: %q", h.Token)
			}
		case h.RefreshToken != "":
			ref = true
			if h.RefreshToken != testRefresh {
				t.Fatalf("refresh 提取错误: %q", h.RefreshToken)
			}
		case h.DeviceID != "":
			dev = true
		}
	}
	if !tok || !ref || !dev {
		t.Fatalf("三类命中缺失: token=%v refresh=%v device=%v", tok, ref, dev)
	}
}

func TestParseLogIgnoresNonAutoglm(t *testing.T) {
	data := makeWAL(
		[2][]byte{internalKey("https://github.com", "gh/token"), []byte(`"eyJhbGciOiJIUzI1NiJ9.eyJnaCI6MX0.zzz_zzz_ZZZ_zzz_zzz_zzz_zzz_zzz_zzz_zzz_zzz_zzz_zzz_zzz_zzz_zzz"`)},
	)
	hits := parseLogHits(data, "x.log")
	if len(hits) != 0 {
		t.Fatalf("非 autoglm key 不应命中，got %d", len(hits))
	}
}

func TestParseLogFragmentedRecord(t *testing.T) {
	// FIRST + LAST 两帧拼接（跨 32KB 边界的场景）
	batch := batchRecord(
		[2][]byte{internalKey("https://autoglm.zhipuai.cn", "autoglm/token"), []byte(`"Bearer ` + testToken + `"`)},
	)
	first := batch[:10]
	last := batch[10:]
	frame := func(t byte, body []byte) []byte {
		var hdr [7]byte
		binary.LittleEndian.PutUint16(hdr[4:6], uint16(len(body)))
		hdr[6] = t
		return append(hdr[:], body...)
	}
	data := append(frame(2, first), frame(4, last)...)
	hits := parseLogHits(data, "f.log")
	if len(hits) != 1 || hits[0].Token != testToken {
		t.Fatalf("分帧记录应正确拼接，got %d hits", len(hits))
	}
}

// ─── .ldb 启发式测试 ───

func TestLdbExtract(t *testing.T) {
	noise := strings.Repeat("\x00\x01\x02", 100)
	content := []byte(noise + `_"https://autoglm.zhipuai.cn\x00\x01autoglm/token" "` + testToken + `" ` + noise)
	toks := ldbExtract(content, targetKeys)
	if len(toks) != 1 || toks[0] != testToken {
		t.Fatalf(".ldb 提取失败: %v", toks)
	}
	// 无 autoglm 痕迹的文件不提取
	if toks := ldbExtract([]byte(`"`+testToken+`"`), targetKeys); len(toks) != 0 {
		t.Fatal("无痕迹文件不应提取")
	}
}

// ─── 目录级扫描测试（复制 + 解析全链路） ───

func TestScanLeveldbDirEndToEnd(t *testing.T) {
	src := t.TempDir()
	// .log：当前 WAL
	_ = os.WriteFile(filepath.Join(src, "000003.log"), makeWAL(
		[2][]byte{internalKey("https://autoglm.zhipuai.cn", "autoglm/token"), []byte(`"Bearer ` + testToken + `"`)},
		[2][]byte{internalKey("https://autoglm.zhipuai.cn", "autoglm/refreshToken"), []byte(`"` + testRefresh + `"`)},
	), 0o600)
	// .ldb：历史数据
	_ = os.WriteFile(filepath.Join(src, "000005.ldb"),
		[]byte(`autoglm/token junk `+testToken+` junk`), 0o600)
	// LOCK 文件（模拟运行时锁——复制器会跳过失败文件，这里文件可读）
	_ = os.WriteFile(filepath.Join(src, "LOCK"), []byte(""), 0o600)

	rep := &ScanReport{}
	hits := scanLeveldbDir(src, rep)
	if len(hits) == 0 {
		t.Fatalf("端到端扫描无命中（notes=%v）", rep.Notes)
	}
	if hits[0].Token != testToken {
		t.Fatalf("token 不匹配: %q", hits[0].Token)
	}
	if hits[0].RefreshToken != testRefresh {
		t.Fatalf("refresh 归并失败: %q", hits[0].RefreshToken)
	}
	if rep.FilesCopied < 2 {
		t.Fatalf("应复制 ≥2 文件，got %d", rep.FilesCopied)
	}
}

func TestMergeHitsByToken(t *testing.T) {
	in := []Hit{
		{Token: "A", Detail: "a.log"},
		{RefreshToken: "RA", Detail: "a.log"},
		{Token: "A", DeviceID: "D", Detail: "b.log"}, // 重复 token，补充字段
		{Token: "B", Detail: "c.log"},
	}
	out := mergeHitsByToken(in)
	if len(out) != 2 {
		t.Fatalf("应去重为 2，got %d", len(out))
	}
	if out[0].RefreshToken != "RA" || out[0].DeviceID != "D" {
		t.Fatalf("字段归并失败: %+v", out[0])
	}
}

// ─── 浏览器枚举测试 ───

func TestListProfiles(t *testing.T) {
	root := t.TempDir()
	for _, p := range []string{"Default", "Profile 1", "Profile 2", "System Profile", "Graphite"} {
		_ = os.MkdirAll(filepath.Join(root, p), 0o700)
	}
	profs := listProfiles(root)
	if len(profs) != 3 {
		t.Fatalf("应枚举 3 个 profile，got %v", profs)
	}
	if profs[0] != "Default" {
		t.Fatalf("Default 应排最前，got %v", profs)
	}
}
