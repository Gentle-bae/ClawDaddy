package api

import (
	"crypto/md5"
	"encoding/hex"
	"io"
	"net/http"
	"time"
)

// timeNowSec 当前 Unix 秒（独立函数便于测试替换时钟）。
func timeNowSec() int64 { return time.Now().Unix() }

// md5hex 十六进制小写 MD5。
func md5hex(s string) string {
	h := md5.Sum([]byte(s))
	return hex.EncodeToString(h[:])
}

// readAll 读取完整请求体（测试用）。
func readAll(r *http.Request) string {
	b, _ := io.ReadAll(r.Body)
	return string(b)
}
