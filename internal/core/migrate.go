package core

// ─── §13：ZCode 产品线移除的数据迁移（用户明确决定，施工单 §13） ───
//
// 背景：用户已有独立的 zcode-switch 工具，ClawDaddy 不再维护 ZCode 产品线
//（internal/zcode 包、UI 分组、导入路径已全部移除）。
//
// 数据处置（不许静默丢数据）：
//   1. 账号库里 provider=="zcode" 的账号：先原样导出（凭据保持加密形态）到数据目录
//      zcode-accounts-backup-YYYYMMDD.json，再从账号库移除；日志写明处理条数。
//   2. 旧版遗留的数据文件 zcode.json（若存在）：改名 zcode.json.removed-backup-YYYYMMDD 保留。
//   3. 只动 ClawDaddy 自己的数据目录；绝不碰 ~/.zcode/v2/（zcode-switch 在用）。

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"clawdaddy/internal/store"
)

// MigrateRemovedProviders ZCode 产品线数据迁移（启动时调用，幂等）。
func (s *Service) MigrateRemovedProviders() {
	day := time.Now().Format("20060102")

	// 1. 账号库里的 zcode 账号 → 备份导出 + 移除
	var removed []store.Account
	var kept []store.Account
	_ = s.Store.WithAccounts(func(list []store.Account) []store.Account {
		for _, a := range list {
			if a.ProviderID() == "zcode" {
				removed = append(removed, a)
				continue
			}
			kept = append(kept, a)
		}
		if len(removed) == 0 {
			return nil // nil = 沿用原切片，不触发写盘
		}
		return kept
	})
	if len(removed) > 0 {
		backup := map[string]any{
			"removed_at": store.NowISO(),
			"reason":     "ZCode 产品线已从 ClawDaddy 移除（用户决定，施工单 §13；zcode-switch 独立工具接管）",
			"accounts":   removed,
		}
		if data, err := json.MarshalIndent(backup, "", "  "); err == nil {
			p := filepath.Join(store.DataDir(), "zcode-accounts-backup-"+day+".json")
			if werr := os.WriteFile(p, data, 0o600); werr == nil {
				s.Log("info", "MIGRATE", fmt.Sprintf("ZCode 账号已备份后移除：%d 条 → %s（凭据保持加密形态）", len(removed), p))
			} else {
				// 备份失败则不删数据：把账号放回（保证不丢）
				s.Log("error", "MIGRATE", "ZCode 账号备份失败，暂不移除："+werr.Error())
				_ = s.Store.WithAccounts(func(list []store.Account) []store.Account {
					return append(list, removed...)
				})
			}
		} else {
			s.Log("error", "MIGRATE", "ZCode 账号序列化失败，暂不移除")
			_ = s.Store.WithAccounts(func(list []store.Account) []store.Account {
				return append(list, removed...)
			})
		}
		s.emitAccounts()
	}

	// 2. 旧版遗留 zcode.json（若有）→ 改名保留
	oldFile := filepath.Join(store.DataDir(), "zcode.json")
	if _, err := os.Stat(oldFile); err == nil {
		renamed := oldFile + ".removed-backup-" + day
		if rerr := os.Rename(oldFile, renamed); rerr == nil {
			s.Log("info", "MIGRATE", "旧版数据文件 zcode.json 已改名保留："+filepath.Base(renamed))
		} else {
			s.Log("warn", "MIGRATE", "zcode.json 改名失败（不影响使用）："+rerr.Error())
		}
	}
}
