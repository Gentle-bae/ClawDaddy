package core

// ─── 刷新/签到互斥（规范 §2.6：同账号 single-flight + 跨进程文件锁） ───
//
// 背景（用户实测根因之一）：调度器轮（runTick）此前绕过串行队列直接执行，
// 与 UI 提交的任务并发；MiniMax/River/Mirasim 的 refreshToken 是轮换式一次性的，
// 两条路径同时刷新同一账号 → 一方成功即作废另一方（invalid_grant 链顶掉）。
//
// 双层防护：
//  1. 进程内 per-account mutex：CheckinAccount / RefreshAccount 入口串行化（覆盖所有调用路径）。
//  2. 跨进程文件锁：多开 ClawDaddy 实例时防双刷（lock 目录 %APPDATA%/ClawDaddy/locks），
//     O_CREATE|O_EXCL 独占创建 + 陈旧锁（>90s）自动接管，避免崩溃残留死锁。

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"clawdaddy/internal/store"
)

// accountMu 按 ID 返回该账号的进程内互斥锁（懒创建，map 读写有锁保护）。
var (
	acctMuMap   = map[string]*sync.Mutex{}
	acctMuMapMu sync.Mutex
)

func accountMu(id string) *sync.Mutex {
	acctMuMapMu.Lock()
	defer acctMuMapMu.Unlock()
	m, ok := acctMuMap[id]
	if !ok {
		m = &sync.Mutex{}
		acctMuMap[id] = m
	}
	return m
}

// withAccountLock 进程内串行执行 fn（同账号同时只有一个刷新/签到在跑）。
func withAccountLock(id string, fn func()) {
	m := accountMu(id)
	m.Lock()
	defer m.Unlock()
	fn()
}

// ─── 跨进程文件锁 ───

const procLockStale = 90 * time.Second

// procLockPath 进程文件锁路径（按 key 哈希，避免非法文件名字符）。
func procLockPath(key string) string {
	sum := sha256.Sum256([]byte(key))
	name := hex.EncodeToString(sum[:12]) + ".lock"
	dir := filepath.Join(store.DataDir(), "locks")
	_ = os.MkdirAll(dir, 0o700)
	return filepath.Join(dir, name)
}

// tryProcLock 尝试拿跨进程锁。拿到返回释放函数；拿不到返回 nil（调用方降级继续，进程内锁仍生效）。
func tryProcLock(key string) func() {
	path := procLockPath(key)
	// 独占创建
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		// 已存在：检查陈旧（进程崩溃残留）→ 超龄接管
		if fi, statErr := os.Stat(path); statErr == nil && time.Since(fi.ModTime()) > procLockStale {
			_ = os.Remove(path)
			f, err = os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		}
		if err != nil {
			return nil
		}
	}
	_, _ = f.WriteString(fmt.Sprintf("pid=%d at=%s\n", os.Getpid(), time.Now().Format(time.RFC3339)))
	_ = f.Close()
	return func() { _ = os.Remove(path) }
}

// withProcLock 跨进程锁包装：拿不到锁时仍执行 fn（进程内互斥兜底，绝不因锁失败阻塞业务）。
func withProcLock(key string, fn func()) {
	release := tryProcLock(key)
	if release != nil {
		defer release()
	}
	fn()
}
