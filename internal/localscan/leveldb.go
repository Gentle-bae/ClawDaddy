// Package localscan 扫描浏览器 Chromium localStorage 里的 AutoClaw 登录态。
//
// 原理（本机实测口径）：AutoClaw 网页端把登录态写在 localStorage：
//
//	autoglm/token        → "Bearer eyJ…"（JSON 字符串）
//	autoglm/refreshToken → refresh token
//	autoglm/deviceId     → 设备号
//	cookie 里也有 access_token / refresh_token（不扫：Chrome 新版 app-bound 加密）
//	URL 参数 ?autoglm_token= 会被网页端 checkToken() 写进 localStorage（官方支持的注入口径）
//
// localStorage 落盘在浏览器的 Chromium LevelDB（Local Storage/leveldb），值是明文
// 不经 DPAPI。key 形如 `_https://autoglm.zhipuai.cn\x00\x01autoglm/token`。
//
// 文件锁（本机实测）：Chrome 运行时 LOG、LOCK、MANIFEST-*、*.log 常被独占，
// .ldb 一般可读。对策：先把整个 leveldb 目录复制到临时目录再解析，单个文件失败
// 跳过不中断；复制走 Go 默认共享读句柄。
package localscan

import (
	"encoding/binary"
	"errors"
	"regexp"
	"strings"
)

// ─── LevelDB WAL（.log）分帧 ───
//
// 文件按 32KB 分块；块内 record：checksum(4) + length(2, LE) + type(1) + data。
// type: 1=FULL 2=FIRST 3=MIDDLE 4=LAST；length==0 且 type==0 是块尾填充。
// 完整记录内容 = WriteBatch：seq(8) + count(4) + N×{type(1) + varint(klen) + key + varint(vlen) + value}

var (
	errTruncated  = errors.New("leveldb 记录被截断")
	errBadCRCSize = errors.New("leveldb 记录头非法")
)

// leveldbRecord 一条解析出的 KV（internalKey 含尾 8 字节 seq/type）。
type leveldbRecord struct {
	Key   []byte
	Value []byte
}

// parseLog 解析 LevelDB WAL/LOG 文件字节 → 记录列表（容忍损坏，尽力而为）。
func parseLog(data []byte) []leveldbRecord {
	var out []leveldbRecord
	var pending []byte // FIRST/MIDDLE/LAST 拼接缓冲
	pos := 0
	for pos+7 <= len(data) {
		length := int(binary.LittleEndian.Uint16(data[pos+4 : pos+6]))
		rtype := data[pos+6]
		if pos+7+length > len(data) {
			break // 尾部截断，丢弃
		}
		body := data[pos+7 : pos+7+length]
		pos += 7 + length
		switch rtype {
		case 1: // FULL
			out = appendBatchRecord(out, body)
		case 2: // FIRST
			pending = append([]byte{}, body...)
		case 3: // MIDDLE
			pending = append(pending, body...)
		case 4: // LAST
			pending = append(pending, body...)
			out = appendBatchRecord(out, pending)
			pending = nil
		default: // 0=填充 / 5+=未来格式：跳过该块剩余
			pos = (pos + 32767) / 32768 * 32768 // 对齐下一块
		}
	}
	return out
}

// appendBatchRecord 解 WriteBatch 编码并追加 KV。
func appendBatchRecord(out []leveldbRecord, batch []byte) []leveldbRecord {
	// seq(8) + count(4)
	if len(batch) < 12 {
		return out
	}
	count := binary.LittleEndian.Uint32(batch[8:12])
	pos := 12
	for i := uint32(0); i < count && pos < len(batch); i++ {
		op := batch[pos]
		pos++
		key, n, ok := readLengthPrefixed(batch, pos)
		if !ok {
			return out
		}
		pos = n
		if op == 1 { // PUT
			val, n2, ok2 := readLengthPrefixed(batch, pos)
			if !ok2 {
				return out
			}
			pos = n2
			out = append(out, leveldbRecord{Key: key, Value: val})
		} else {
			// DELETE 只在 batch 里写 key
			_ = key
		}
	}
	return out
}

// readLengthPrefixed 读 varint32 长度前缀的数据块。
func readLengthPrefixed(data []byte, pos int) ([]byte, int, bool) {
	v, n := binary.Uvarint(data[pos:])
	if n <= 0 || v > uint64(len(data)) {
		return nil, pos, false
	}
	start := pos + n
	end := start + int(v)
	if end > len(data) {
		return nil, pos, false
	}
	return data[start:end], end, true
}

// stripInternalKeyTrailer InternalKey 去掉尾 8 字节（seq<<8|type）得 user key。
func stripInternalKeyTrailer(k []byte) []byte {
	if len(k) > 8 {
		return k[:len(k)-8]
	}
	return nil
}

// ─── .ldb（SSTable）启发式扫描 ───
//
// 完整 SSTable 解析需要 block 重建 + snappy（超出轻量实现范围）。实践上 token 以
// 明文出现在数据块里：先用"文件是否含 autoglm 痕迹"过滤，再正则提取 JWT。

var ldbJWTRe = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(\.[A-Za-z0-9_-]{10,})?`)

// ldbExtract 在 SSTable 原始字节里提取候选 token（key 名邻近校验防误抓）。
func ldbExtract(data []byte, keyNames []string) []string {
	low := strings.ToLower(string(data))
	if !strings.Contains(low, "autoglm") {
		return nil
	}
	// 关键 key 名必须出现（token/refreshToken），减少误抓
	hit := false
	for _, kn := range keyNames {
		if strings.Contains(low, strings.ToLower(kn)) {
			hit = true
			break
		}
	}
	if !hit {
		return nil
	}
	var out []string
	for _, m := range ldbJWTRe.FindAllString(string(data), -1) {
		if len(m) > 60 && len(m) < 4096 {
			out = append(out, m)
		}
	}
	return out
}
