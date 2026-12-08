package core

// ─── 验证/签到失败统一分类（规范 §2.2 / §6 状态机） ───
//
// 分类决定入库与调度策略：
//   needs_relogin   凭据已被服务端作废/过期且无法自动续期 → 入库但 Enabled=false，不参与自动签到
//   expired         token 已过有效期（可尝试一次刷新）→ 与 needs_relogin 同策略
//   network_error   网络层失败（EOF/超时/DNS）→ 暂时性，保持 Enabled=true 可重试
//   rate_limited    429/限频 → 保持 Enabled=true，退避后重试
//   unsupported     该产品线不支持此操作 → 不入库
//   wrong_region    区域端点不匹配 → 保持 Enabled=true（换端点可解）
//
// 分类只依据错误文本的稳定特征（各 provider 的哨兵错误/HTTP 状态码文案），
// 绝不把失败笼统标成 "failed" 后拿去自动签到。

import (
	"strings"
	"time"

	"clawdaddy/internal/store"
)

// VerifyClass 验证失败分类。
type VerifyClass string

const (
	ClassNeedsRelogin VerifyClass = "needs_relogin"
	ClassExpired      VerifyClass = "expired"
	ClassNetworkError VerifyClass = "network_error"
	ClassRateLimited  VerifyClass = "rate_limited"
	ClassUnsupported  VerifyClass = "unsupported"
	ClassWrongRegion  VerifyClass = "wrong_region"
)

// Classify 非失败返回 ""；失败按文本特征归类。
// 稳定特征来源：
//   - minimax.ErrAuth "MiniMax 凭据已失效 (401)" / ErrRefreshAuth "刷新凭据已被服务端拒绝"
//   - workbuddy.ErrAuthInvalid "凭据链已被服务端作废"
//   - trae "凭据已失效"；doubao "会话已失效"
//   - 通用网络层：EOF / connection / timeout / DNS / proxy
func Classify(err error) VerifyClass {
	if err == nil {
		return ""
	}
	msg := err.Error()
	low := strings.ToLower(msg)
	switch {
	case containsAny(low,
		"401", "403", "凭据已失效", "凭据链已被服务端作废", "令牌已过期", "token 已失效",
		"token已失效", "登录失效", "未登录", "会话已失效", "invalid_grant",
		"刷新凭据已被服务端拒绝", "已被作废", "请重新登录", "unauthenticated",
		"不是 workbuddy/codebuddy", "无法识别的 token", "token 验证失败"):
		return ClassNeedsRelogin
	case containsAny(low, "已过期（", "expired", "过期"):
		// "token 验证失败（code=401" 已在上面命中；这里兜底纯过期文案
		return ClassExpired
	case containsAny(low,
		"eof", "connection", "timeout", "超时", "dns", "network", "网络错误",
		"broken pipe", "reset by peer", "tls:", "proxy", "no such host",
		"dial tcp", "connect:", "所有已知服务"):
		return ClassNetworkError
	case containsAny(low, "429", "限频", "rate limit", "too many requests"):
		return ClassRateLimited
	case containsAny(low, "不支持", "unsupported"):
		return ClassUnsupported
	case containsAny(low, "国际版", "区域", "region"):
		return ClassWrongRegion
	}
	// 未知失败：按暂时性网络问题处理（保持可重试，不冒充凭据失效）
	return ClassNetworkError
}

// BlocksAutoCheckin 该分类是否禁止参与自动签到。
// 实测 BUG-K 口径：验证未通过（含暂时性 network_error/rate_limited）一律不参与自动签到，
// 经手动「刷新额度」验证成功后由 markVerifiedIfPending 复启用。
func (c VerifyClass) BlocksAutoCheckin() bool {
	switch c {
	case ClassNeedsRelogin, ClassExpired, ClassUnsupported,
		ClassNetworkError, ClassRateLimited, ClassWrongRegion:
		return true
	}
	return false
}

// UserHint 面向用户的下一步提示（UI/日志共用；不含任何凭据）。
func (c VerifyClass) UserHint() string {
	switch c {
	case ClassNeedsRelogin:
		return "凭据已失效，请在账号卡片点「重新登录」完成再启"
	case ClassExpired:
		return "凭据已过期，可尝试刷新；失败则需重新登录"
	case ClassNetworkError:
		return "网络暂不可达，稍后重试即可"
	case ClassRateLimited:
		return "触发限频，退避后自动恢复"
	case ClassUnsupported:
		return "该产品线不支持此操作"
	case ClassWrongRegion:
		return "区域端点不匹配，请检查账号区域设置"
	}
	return ""
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// ─── 账号有效状态派生（规范 §6：valid / expired / needs_relogin / disabled / …） ───

// IsFailureStatus 运行失败类状态（额度/验证未过；处于这些状态的账号不算「可用」。
// UI「异常/未验证」统计与 markVerifiedIfPending 复用判断共用）。
func IsFailureStatus(st string) bool {
	switch st {
	case "needs_relogin", "expired", "token_expired", "verify_failed",
		"network_error", "rate_limited":
		return true
	}
	return false
}

// AccountEffectiveState 账号当前有效状态（UI 状态点 + 调度过滤共用）。
// 口径（实测 BUG-C/BUG-I 修复）：
//  1. 最近结果为失效/异常类 → 对应状态（needs_relogin/verify_failed → 需重登；
//     token_expired/expired → 过期；network_error/rate_limited → 原样）——
//     即使 Enabled=false 也要显示具体原因（实测 ZCode 卡：停用+需重登却只显示"已停用"）；
//  2. 任何 expiresAt < now（非零值）一律 expired —— 不管 Enabled 与 last_result
//     （实测 bae：enabled=true + last_result=renewed + 凭据 10-21 已过期，旧口径永远不进「需重新登录」）；
//  3. 其余 Enabled=false → disabled；4. 其余 valid。
func AccountEffectiveState(a store.Account) string {
	if a.LastResult != nil {
		switch a.LastResult.Status {
		case "needs_relogin", "verify_failed":
			return "needs_relogin"
		case "token_expired", "expired":
			return "expired"
		case "network_error":
			return "network_error"
		case "rate_limited":
			return "rate_limited"
		}
	}
	if t := parseISOTime(a.ExpiresAt); !t.IsZero() && t.Before(time.Now()) {
		return "expired"
	}
	if !a.Enabled {
		return "disabled"
	}
	return "valid"
}

// StateLabel 状态显示名。
func StateLabel(st string) string {
	switch st {
	case "valid":
		return "正常"
	case "needs_relogin":
		return "需重新登录"
	case "expired":
		return "已过期"
	case "disabled":
		return "已停用"
	case "rate_limited":
		return "限频中"
	case "network_error":
		return "网络异常"
	}
	return st
}
