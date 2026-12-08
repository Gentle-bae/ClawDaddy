package api

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// 内置公开常量（客户端 bundle 中自带，见逆向报告 E2-H1/W3：任何持应用副本者均可构造）
const (
	AppID  = "100003"
	AppKey = "38d2391985e2369a5fb8227d8e6cd5e5"

	HostCNPrimary = "https://autoglm-api.zhipuai.cn"              // 网页端 getApiHost（实测可用）
	HostCNAccel   = "https://autoglm-acceleration-api.zhipuai.cn" // 桌面端 identity_gateway
	HostIntl      = "https://autoglm-api.z.ai"                    // 国际站推测（可设置覆盖）

	// 业务错误码（桌面端 checkin 模块 yDe 码表）
	CodeUnauth          = 410000
	CodeUnauthLegacy    = 400000
	CodeNotEligible     = 650301
	CodeProcessing      = 650302
	CodeIdentityUnavail = 650303
	CodeAlreadyClaimed  = 650304
)

var (
	ErrUnauth = errors.New("token 已失效（未认证）")
)

// Client 单个账号的 API 客户端。并发安全。
type Client struct {
	http         *http.Client
	Primary      string // 主 host（网页端已验证）
	Accel        string // 桌面端 host（签到 card/claim 兜底）
	Token        string // access token（裸值，不含 Bearer 前缀）
	RefreshToken string
	DeviceID     string
	UserAgent    string
	Lang         string
	Timeout      time.Duration
}

// SignHeader 按还原的公式构造签名头组：MD5(appId & ts & appKey)。
func SignHeader(nowSec int64) (appid, ts, sign string) {
	s := strconv.FormatInt(nowSec, 10)
	h := md5.Sum([]byte(AppID + "&" + s + "&" + AppKey))
	return AppID, s, hex.EncodeToString(h[:])
}

func NewClient(token, refreshToken, deviceID, primary, accel string) *Client {
	if primary == "" {
		primary = HostCNPrimary
	}
	if accel == "" {
		accel = HostCNAccel
	}
	if deviceID == "" {
		deviceID = NewUUID()
	}
	return &Client{
		http:         &http.Client{Timeout: 20 * time.Second},
		Primary:      primary,
		Accel:        accel,
		Token:        normalizeToken(token),
		RefreshToken: normalizeToken(refreshToken),
		DeviceID:     deviceID,
		UserAgent:    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 ClawDaddy/1.0",
		Lang:         "zh-CN",
		Timeout:      20 * time.Second,
	}
}

// NormalizeToken 清洗用户粘贴的 token：去引号/空白/Bearer 前缀/cookie 形式。
func NormalizeToken(v string) string { return normalizeToken(v) }

// BareToken 与 NormalizeToken 同义（CreditDaddy bareToken 口径的别名）。
func BareToken(v string) string { return normalizeToken(v) }

func normalizeToken(v string) string {
	v = strings.TrimSpace(v)
	v = strings.Trim(v, "\"'")
	// 支持 "token=xxx" 的 cookie 粘贴形态
	if i := strings.LastIndex(v, "access_token="); i >= 0 {
		rest := v[i+len("access_token="):]
		if j := strings.IndexAny(rest, ";,& \t"); j >= 0 {
			rest = rest[:j]
		}
		v = rest
	}
	if strings.HasPrefix(strings.ToLower(v), "bearer ") {
		v = v[7:]
	}
	return strings.TrimSpace(v)
}

// refreshTokenValue 读取 refresh token 字段（留作方法名避让）。
func (c *Client) refreshTokenValue() string { return c.RefreshToken }

func NewUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// baseHeaders 构造通用请求头。
// 头组口径（CreditDaddy 2026-11 实测）：UA 必须是 AutoClaw/<ver>（库默认/Chrome UA
// 会被上游 WAF 405），X-Product=autoclaw，桌面端身份头 X-Tm/X-Channel/X-Version/X-Client-Type。
func (c *Client) baseHeaders() map[string]string {
	appid, ts, sign := SignHeader(time.Now().Unix())
	h := map[string]string{
		"Authorization":    "Bearer " + c.Token,
		"X-Auth-Appid":     appid,
		"X-Auth-TimeStamp": ts,
		"X-Auth-Sign":      sign,
		"X-Lang":           c.Lang,
		"X-Product":        "autoclaw",
		"X-Tm":             "win",
		"X-Version":        ClientVersion,
		"X-Channel":        "official",
		"X-Client-Type":    "pc",
		"User-Agent":       "AutoClaw/" + ClientVersion,
		"Accept":           "application/json, text/plain, */*",
		"Origin":           "http://localhost:18432",
		"Referer":          "http://localhost:18432/",
	}
	return h
}

// ClientVersion 桌面端版本口径（信用身份头用；v2 实测 2.6.0 为国内版现行版本）。
const ClientVersion = "2.6.0"

// request 发起请求并解析业务信封。host 列表按序尝试（首个连通/业务成功的 host 胜出）。
func (c *Client) request(ctx context.Context, hosts []string, method, path string, query url.Values, body any, extra map[string]string) (*Envelope, error) {
	if len(hosts) == 0 {
		hosts = []string{c.Primary, c.Accel}
	}
	var lastErr error
	var lastEnv *Envelope
	for i, host := range hosts {
		u := host + path
		if len(query) > 0 {
			u += "?" + query.Encode()
		}
		env, err := c.once(ctx, u, method, body, extra)
		if err != nil {
			lastErr = err
			continue // 网络层失败 → 换下一个 host
		}
		if env.OK() || i == len(hosts)-1 {
			return env, nil
		}
		lastEnv = env
		// 非 OK 且还有下一个 host：未认证类错误不换 host（token 与 host 无关），
		// 其他业务错误（如 host 不支持该路由 404/401 语义）尝试下一个 host
		if env.Unauth() {
			return env, nil
		}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return lastEnv, nil
}

func (c *Client) once(ctx context.Context, u, method string, body any, extra map[string]string) (*Envelope, error) {
	var rdr io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rdr = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rdr)
	if err != nil {
		return nil, err
	}
	for k, v := range c.baseHeaders() {
		req.Header.Set(k, v)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	env := &Envelope{}
	if err := json.Unmarshal(raw, env); err != nil {
		// HTTP 层错误码（非 JSON 响应）
		return &Envelope{Code: resp.StatusCode, Msg: fmt.Sprintf("HTTP %d（非 JSON 响应）", resp.StatusCode), Raw: raw}, nil
	}
	// 部分 4xx 响应信封里 code 缺失：用 HTTP 状态码兜底
	if env.Code == 0 && resp.StatusCode >= 400 && len(env.Raw) == 0 {
		env.Code = resp.StatusCode
	}
	return env, nil
}

// DetectHost 用 token 探测可用 host：对每个 host 调 user-profile，返回首个 code==0 的。
func DetectHost(ctx context.Context, token, deviceID string, candidates ...string) (primary, accel string, err error) {
	if len(candidates) == 0 {
		candidates = []string{HostCNPrimary, HostCNAccel, HostIntl}
	}
	for _, host := range candidates {
		c := NewClient(token, "", deviceID, host, host)
		env, e := c.request(ctx, []string{host}, "POST", "/userapi/v1/user-profile", nil,
			map[string]any{"device_id": c.DeviceID, "source_id": "web"}, nil)
		if e != nil {
			continue
		}
		if env.OK() {
			if isAccel(host) {
				return host, host, nil
			}
			return host, HostCNAccel, nil
		}
	}
	return "", "", errors.New("token 在所有已知 host 上均验证失败")
}

func isAccel(host string) bool {
	return strings.Contains(host, "acceleration")
}

// hostsFor 路由分组：assetmgr/userapi 走 primary 优先；asset-operation（签到）桌面端在
// acceleration host 上，两处都试。
func (c *Client) hostsFor(path string) []string {
	if strings.HasPrefix(path, "/asset-operation/") {
		return []string{c.Accel, c.Primary}
	}
	return []string{c.Primary, c.Accel}
}

// ─── 业务接口 ───

// Profile 用户资料（POST user-profile，网页端同款 body）。
func (c *Client) Profile(ctx context.Context) (*Profile, *Envelope, error) {
	env, err := c.request(ctx, c.hostsFor("/userapi/v1/user-profile"), "POST", "/userapi/v1/user-profile", nil,
		map[string]any{"device_id": c.DeviceID, "source_id": "web"}, nil)
	if err != nil || !env.OK() {
		return nil, env, err
	}
	o := decodeObj(env.Raw)
	p := &Profile{
		UserID:      pickStr(o, "user_id", "uid", "id"),
		Phone:       pickStr(o, "phone", "mobile", "phone_number"),
		Nickname:    pickStr(o, "nickname", "nick_name", "name", "username", "display_name"),
		Email:       pickStr(o, "email"),
		AccountType: pickStr(o, "account_type", "accountType"),
		IsGuest:     pickBool(o, "is_guest", "isGuest"),
	}
	return p, env, nil
}

// Wallets 钱包余额：v2 wallets，失败回退 v1 wallet-instances。
func (c *Client) Wallets(ctx context.Context) (*WalletSet, error) {
	q := url.Values{"biz_app_id": []string{"autoclaw"}}
	var v1Err error
	env, err := c.request(ctx, c.hostsFor("/agent-assetmgr/api/v2/wallets"), "GET", "/agent-assetmgr/api/v2/wallets", q, nil, nil)
	if err == nil && env.OK() && len(env.Raw) > 2 {
		ws := ParseWallets(env.Raw)
		if ws.Total > 0 || len(ws.Wallets) > 0 {
			return ws, nil
		}
	}
	env2, err2 := c.request(ctx, c.hostsFor("/agent-assetmgr/api/v1/wallet-instances"), "GET", "/agent-assetmgr/api/v1/wallet-instances", q, nil, nil)
	if err2 == nil && env2.OK() {
		return ParseWalletInstances(env2.Raw), nil
	}
	if err == nil && !env.OK() {
		return nil, fmt.Errorf("wallets: code=%d %s", env.Code, env.Msg)
	}
	v1Err = err2
	if v1Err != nil {
		return nil, v1Err
	}
	if err != nil {
		return nil, err
	}
	return &WalletSet{}, nil
}

// Expiring 即将过期积分。
func (c *Client) Expiring(ctx context.Context) (int64, string, error) {
	q := url.Values{"biz_app_id": []string{"autoclaw"}}
	env, err := c.request(ctx, c.hostsFor("/agent-assetmgr/api/v1/points/expiring"), "GET", "/agent-assetmgr/api/v1/points/expiring", q, nil, nil)
	if err != nil || !env.OK() {
		return 0, "", err
	}
	o := decodeObj(env.Raw)
	return pickNum(o, "expiring_points", "expiring"), pickStr(o, "expire_time_value") + " " + pickStr(o, "expire_time_type"), nil
}

// CheckinCard 今日签到卡片（GET，X-Request-ID 必带）。
func (c *Client) CheckinCard(ctx context.Context) (*CheckinCard, *Envelope, error) {
	env, err := c.request(ctx, c.hostsFor("/asset-operation/api/v1/checkin/card"), "GET",
		"/asset-operation/api/v1/checkin/card", nil, nil, map[string]string{"X-Request-ID": NewUUID()})
	if err != nil {
		return nil, env, err
	}
	if !env.OK() {
		return nil, env, nil
	}
	return ParseCheckinCard(env.Raw), env, nil
}

// CheckinClaim 领取签到（POST，body 仅 client_request_id —— 幂等 UUID）。
func (c *Client) CheckinClaim(ctx context.Context, idempotencyKey string) (*ClaimResult, *Envelope, error) {
	if idempotencyKey == "" {
		idempotencyKey = NewUUID()
	}
	env, err := c.request(ctx, c.hostsFor("/asset-operation/api/v1/checkin/claim"), "POST",
		"/asset-operation/api/v1/checkin/claim", nil,
		map[string]any{"client_request_id": idempotencyKey},
		map[string]string{"X-Request-ID": NewUUID()})
	if err != nil {
		return nil, env, err
	}
	if !env.OK() {
		return mapCode(env), env, nil
	}
	return ParseClaim(env.Raw), env, nil
}

// mapCode 把签到业务码映射为 ClaimResult（对齐客户端 Y3r 码表）。
func mapCode(env *Envelope) *ClaimResult {
	switch env.Code {
	case CodeAlreadyClaimed:
		return &ClaimResult{Outcome: "already_claimed", Message: "今日已领取"}
	case CodeProcessing:
		return &ClaimResult{Outcome: "processing", Message: "服务端处理中，稍后重试"}
	case CodeNotEligible:
		return &ClaimResult{Outcome: "not_eligible", Message: "当前无领取资格（可能未开放）"}
	case CodeIdentityUnavail:
		return &ClaimResult{Outcome: "identity_unavailable", Message: "身份服务暂不可用"}
	case CodeUnauth, CodeUnauthLegacy:
		return &ClaimResult{Outcome: "unauthenticated", Message: "token 已失效"}
	default:
		return &ClaimResult{Outcome: "failed", Message: fmt.Sprintf("code=%d %s", env.Code, env.Msg)}
	}
}

// TasksStatus 积分任务状态（GET tasks/status，网页端 X-Agent-OS: web）。
func (c *Client) TasksStatus(ctx context.Context) ([]*PointTask, *Envelope, error) {
	env, err := c.request(ctx, c.hostsFor("/agent-assetmgr/api/v1/tasks/status"), "GET",
		"/agent-assetmgr/api/v1/tasks/status", nil, nil, nil)
	if err != nil {
		return nil, env, err
	}
	if !env.OK() {
		return nil, env, nil
	}
	return ParseTasksStatus(env.Raw), env, nil
}

// TaskClaim 领取积分任务。仅允许在 status==completed 时调用（防误锁未完成任务，
// 见分析报告 W1：预领取未完成任务会永久卡死状态机）。
func (c *Client) TaskClaim(ctx context.Context, taskCode, clientVersion string) (*Envelope, error) {
	body := map[string]any{
		"biz_app_id":     "autoclaw",
		"task_category":  taskCode,
		"client_version": clientVersion,
		"os":             "win",
		"device_id":      c.DeviceID,
		"source_id":      "web",
	}
	env, err := c.request(ctx, c.hostsFor("/agent-assetmgr/api/v1/identity-tasks/claim"), "POST",
		"/agent-assetmgr/api/v1/identity-tasks/claim", nil, body, nil)
	return env, err
}

// Ledgers 积分流水（网页端 asset_type=points）。
func (c *Client) Ledgers(ctx context.Context, cursor string, pageSize int) (*LedgerPage, *Envelope, error) {
	if pageSize <= 0 || pageSize > 50 {
		pageSize = 10
	}
	q := url.Values{
		"asset_type":  []string{"points"},
		"wallet_type": []string{"all"},
		"page_size":   []string{strconv.Itoa(pageSize)},
	}
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	env, err := c.request(ctx, c.hostsFor("/agent-assetmgr/api/v1/ledgers_std"), "GET",
		"/agent-assetmgr/api/v1/ledgers_std", q, nil, nil)
	if err != nil {
		return nil, env, err
	}
	if !env.OK() {
		return nil, env, nil
	}
	return ParseLedgers(env.Raw), env, nil
}

// Refresh 刷新 token（POST /userapi/v1/refresh）。
func (c *Client) Refresh(ctx context.Context) (*TokenPair, *Envelope, error) {
	if c.refreshTokenValue() == "" {
		return nil, nil, errors.New("未配置 refresh_token，无法刷新")
	}
	body := map[string]any{
		"refresh_token": c.refreshTokenValue(),
		"device_id":     c.DeviceID,
		"source_id":     "web",
	}
	env, err := c.request(ctx, c.hostsFor("/userapi/v1/refresh"), "POST", "/userapi/v1/refresh", nil, body, nil)
	if err != nil {
		return nil, env, err
	}
	if !env.OK() {
		return nil, env, nil
	}
	return ParseTokenPair(env.Raw), env, nil
}

// UserInfoReport 桌面端登录后的“登录日积分”上报入口（IPC 名 daily_credits.claim）。
// 幂等，服务端按 identity+业务日判重。
func (c *Client) UserInfoReport(ctx context.Context) (*Envelope, error) {
	body := map[string]any{
		"source_id": "autoclaw",
		"device_id": c.DeviceID,
	}
	env, err := c.request(ctx, c.hostsFor("/userapi/v1/user-info"), "POST", "/userapi/v1/user-info", nil, body, nil)
	return env, err
}
