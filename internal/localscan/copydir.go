package localscan

import (
	"io"
	"os"
	"path/filepath"
	"strings"
)

// copyDirBestEffort 尽力复制目录内容（只复制关心的文件类型；单文件失败跳过）。
// 返回成功复制的文件数。
func copyDirBestEffort(srcDir, dstDir string) int {
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".ldb") && !strings.HasSuffix(name, ".log") &&
			!strings.HasPrefix(name, "MANIFEST-") && name != "CURRENT" {
			continue
		}
		if err := copyFile(filepath.Join(srcDir, name), filepath.Join(dstDir, name)); err != nil {
			continue // 被独占锁住的文件：跳过不中断（LOCK 常见）
		}
		n++
	}
	return n
}

// copyFile 共享读复制单个文件。
func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil {
		return err
	}
	if st.Size() > 512<<20 { // 512MB 上限：防御异常巨文件
		return errTooLarge
	}
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return nil
}

var errTooLarge = os.ErrInvalid
