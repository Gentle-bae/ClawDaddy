package autoclaw

import (
	"os"
	"path/filepath"
)

// readFileShared 宽容地读取同目录文件。
// Go 在 Windows 上 os.OpenFile 已带 FILE_SHARE_READ|FILE_SHARE_WRITE，
// 足以读 Electron/Chromium 正常句柄打开的文件；被完全独占的文件返回错误，
// 由调用方容错跳过（绝不因单个文件失败中断整个扫描）。
func readFileShared(dir, name string) ([]byte, error) {
	return os.ReadFile(filepath.Join(dir, name))
}
