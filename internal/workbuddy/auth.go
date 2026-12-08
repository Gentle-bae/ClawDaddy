package workbuddy

// ─── 官方浏览器登录（CreditDaddy workbuddyAuth.js 移植） ───
//
// 与 WorkBuddy 桌面端（platform=WorkBuddy）同一流程：
//   1. POST {host}/v2/plugin/auth/state?platform=WorkBuddy        → {state, authUrl}
//   2. 用户在浏览器打开 authUrl 登录
//   3. GET  {host}/v2/plugin/auth/token?state=…                   code 11217 = 等待
//   4. GET  {host}/v2/plugin/login/account?state=…（Bearer）       code 12151 = 等待
//   5. GET  {host}/v2/plugin/accounts（Bearer）                    账号列表（best-effort）
//
// 3~5 组装成与 workbuddy-desktop.info 同构的会话，供 sessionToAccount 口径入库；
// 因此浏览器登录的账号与本机导入一样可签到、查积分、切换客户端。
// 国内版走 www.codebuddy.cn；国际版走 www.workbuddy.ai。

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	pluginPlatform       = "WorkBuddy"
	pluginUserAgent      = "CLI/2.108.1 CodeBuddy/2.108.1"
	retryFetchTokenCode  = 11217
	retryFetchActionCode = 12151
	accountMaxAttempts   = 8 // 拿到 token 后账号信息迟迟不就绪时，退化为仅 token 入库
)

// PluginHost 产品线 → 插件鉴权 host。
func PluginHost(provider string) string {
	if provider == ProviderIntl {
		return "www.workbuddy.ai"
	}
	return "www.codebuddy.cn"
}

func pluginHeaders(host string, extra map[string]string) map[string]string {
	h := map[string]string{
		"Accept":           "application/json",
		"Content-Type":     "application/json",
		"User-Agent":       pluginUserAgent,
		"X-Requested-With": "XMLHttpRequest",
		"X-Domain":         host,
		"X-Product":        "SaaS",
	}
	for k, v := range extra {
		h[k] = v
	}
	return h
}

var anonHeaders = map[string]string{
	"X-No-Authorization":   "true",
	"X-No-User-Id":         "true",
	"X-No-Enterprise-Id":   "true",
	"X-No-Department-Info": "true",
}

// pluginJSON 带 15s 超时的插件接口调用；返回 HTTP 状态 + JSON body（可能为 nil）。
func pluginJSON(ctx context.Context, method, url string, headers map[string]string, body string) (int, map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, strings.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	client := &http.Client{Timeout: 15 * time.Second}
	res, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 2<<20))
	if err != nil {
		return res.StatusCode, nil, err
	}
	var m map[string]any
	if len(data) > 0 {
		_ = json.Unmarshal(data, &m)
	}
	return res.StatusCode, m, nil
}

// LoginState 一次登录会话的服务端状态（调用方持有并轮询）。
type LoginState struct {
	Provider string
	Host     string
	State    string
	AuthURL  string

	token        map[string]any
	account      map[string]any
	accountTries int
}

// StartLogin 初始化官方插件登录，返回 authUrl（用户浏览器打开）。
func StartLogin(ctx context.Context, provider string) (*LoginState, error) {
	host := PluginHost(provider)
	code, body, err := pluginJSON(ctx, http.MethodPost,
		fmt.Sprintf("https://%s/v2/plugin/auth/state?platform=%s", host, pluginPlatform),
		pluginHeaders(host, map[string]string{"X-No-Authorization": "true", "X-No-User-Id": "true"}),
		"{}")
	if err != nil {
		return nil, fmt.Errorf("WorkBuddy 登录初始化失败：%v", err)
	}
	d, _ := body["data"].(map[string]any)
	state, _ := d["state"].(string)
	authURL, _ := d["authUrl"].(string)
	if code != http.StatusOK || codeNum(body) != 0 || state == "" || authURL == "" {
		return nil, fmt.Errorf("WorkBuddy 登录初始化失败：%s", pluginMsg(body, code))
	}
	return &LoginState{Provider: provider, Host: host, State: state, AuthURL: authURL}, nil
}

// Poll 单次轮询。返回：
//   - done=false：仍在等待（用户还没完成授权/账号信息未就绪）
//   - done=true：拿到会话（session 供 WriteSession / 入库）
//   - 非等待类错误直接返回 error（终止轮询）
func (ls *LoginState) Poll(ctx context.Context) (session map[string]any, done bool, err error) {
	// 阶段 1：等 token
	if ls.token == nil {
		code, body, perr := pluginJSON(ctx, http.MethodGet,
			fmt.Sprintf("https://%s/v2/plugin/auth/token?state=%s", ls.Host, ls.State),
			pluginHeaders(ls.Host, anonHeaders), "")
		if perr != nil || code >= 500 || code == http.StatusTooManyRequests {
			return nil, false, nil // 网络抖动：继续等
		}
		if codeNum(body) == retryFetchTokenCode {
			return nil, false, nil // 用户尚未完成授权
		}
		d, _ := body["data"].(map[string]any)
		if code != http.StatusOK || codeNum(body) != 0 || d == nil || jstr(d, "accessToken") == "" {
			return nil, false, fmt.Errorf("WorkBuddy 授权失败：%s", pluginMsg(body, code))
		}
		now := time.Now().UnixMilli()
		d["domain"] = firstStr(d, "domain")
		if firstStr(d, "domain") == "" {
			d["domain"] = ls.Host
		}
		d["lastRefreshTime"] = now
		if expiresIn := jnum(d, "expiresIn"); expiresIn > 0 {
			d["expiresAt"] = now + int64(expiresIn*1000)
		}
		if refreshExp := jnum(d, "refreshExpiresIn"); refreshExp > 0 {
			d["refreshExpiresAt"] = now + int64(refreshExp*1000)
		}
		ls.token = d
	}
	// 阶段 2：等账号信息（迟迟不就绪 → 退化为仅 token）
	auth := map[string]string{"Authorization": "Bearer " + anyStr(ls.token["accessToken"])}
	ls.accountTries++
	code, body, perr := pluginJSON(ctx, http.MethodGet,
		fmt.Sprintf("https://%s/v2/plugin/login/account?state=%s", ls.Host, ls.State),
		pluginHeaders(ls.Host, mergeHeaders(auth, map[string]string{
			"X-No-User-Id": "true", "X-No-Enterprise-Id": "true", "X-No-Department-Info": "true",
		})), "")
	if perr == nil && code == http.StatusOK && codeNum(body) == 0 {
		if d, ok := body["data"].(map[string]any); ok {
			ls.account = d
		}
	} else if ls.accountTries < accountMaxAttempts &&
		(perr != nil || codeNum(body) == retryFetchActionCode || code == 401 || code == 403 || code >= 500) {
		return nil, false, nil
	}
	// 阶段 3：账号列表（best-effort）
	var list []any
	if ls.account != nil {
		_, lbody, lerr := pluginJSON(ctx, http.MethodGet,
			fmt.Sprintf("https://%s/v2/plugin/accounts", ls.Host), pluginHeaders(ls.Host, auth), "")
		if lerr == nil {
			if d, ok := lbody["data"].(map[string]any); ok {
				if arr, ok := d["accounts"].([]any); ok {
					list = arr
				}
			}
		}
	}
	// 组装与 workbuddy-desktop.info 同构的会话
	session = map[string]any{"auth": ls.token}
	if ls.account != nil {
		uid := anyStr(ls.account["uid"])
		var mine map[string]any
		for _, it := range list {
			m, _ := it.(map[string]any)
			if m != nil && anyStr(m["uid"]) == uid {
				mine = m
				break
			}
		}
		acc := mergeMaps(mine, ls.account)
		acc["lastLogin"] = true
		session["account"] = acc
		var enabled []any
		for _, it := range list {
			if m, _ := it.(map[string]any); m != nil && m["pluginEnabled"] == true {
				enabled = append(enabled, m)
			}
		}
		session["accounts"] = enabled
		session["allAccounts"] = list
	}
	return session, true, nil
}

// SessionToAccount 官方登录会话 → 账号记录（与本地会话同口径）。
// account 为 nil 时只保留 token（可签到/查积分，不能切换客户端）。
func SessionToAccount(session map[string]any) *SessionAccount {
	rec := sessionToAccount(session, nil, true)
	return rec
}

// ─── 小工具 ───

func codeNum(body map[string]any) int {
	if v, ok := body["code"].(float64); ok {
		return int(v)
	}
	return -1
}

func pluginMsg(body map[string]any, httpStatus int) string {
	if msg := firstStr(body, "msg", "message"); msg != "" {
		return msg
	}
	return fmt.Sprintf("HTTP %d", httpStatus)
}

func mergeHeaders(base, extra map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func mergeMaps(base, add map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range add {
		out[k] = v
	}
	return out
}

// anyStr 任意值取字符串。
func anyStr(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}
