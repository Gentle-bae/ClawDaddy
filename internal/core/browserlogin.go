package core

// ─── 浏览器登录（点开浏览器 → 自动监控 → 入库） ───
//
// 流程：基线扫描（已存在的 token 不算新登录）→ 系统浏览器打开登录页 →
// 每 3 秒增量扫描浏览器 localStorage → 新 token 立即验证（VerifyAndStore，
// 与本机导入共用同一条入库路径）→ 事件推送 UI。超时 4 分钟。

import (
	"fmt"
	"sync"

	"clawdaddy/internal/browserlogin"
	"clawdaddy/internal/localscan"
)

// blMu 串行化浏览器登录会话（全局同一时间一个）。
var blMu sync.Mutex

// serviceCollector 把 localscan.Collect 适配成 browserlogin.Collector。
type serviceCollector struct{}

func (serviceCollector) Collect(ids []string) ([]localscan.Hit, *localscan.ScanReport) {
	return localscan.Collect(ids)
}

// StartBrowserLogin 启动浏览器登录捕获（异步）。事件经 Emit("browserlogin", …) 推送 UI。
func (s *Service) StartBrowserLogin() error {
	blMu.Lock()
	defer blMu.Unlock()
	if browserlogin.Running() {
		return fmt.Errorf("已有浏览器登录会话在进行中")
	}
	// s 已实现 browserlogin.Verifier（localimport.go 的 VerifyAndStore）
	_, err := browserlogin.Start(serviceCollector{}, s, func(e browserlogin.Event) {
		s.Emit("browserlogin", e)
		s.Log("info", "BLOGIN", e.Message)
	})
	if err != nil {
		return err
	}
	s.Log("info", "BLOGIN", "浏览器登录监控已启动（基线 → 每 3 秒增量 → 自动验证入库）")
	return nil
}

// CancelBrowserLogin 取消进行中的会话。
func (s *Service) CancelBrowserLogin() {
	browserlogin.Cancel()
	s.Log("info", "BLOGIN", "已请求取消浏览器登录监控")
}
