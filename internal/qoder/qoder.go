// Package qoder — Qoder 国际版 / 国内版客户端（CreditDaddy qoderClient + authDevice 移植）。
//
// 协议要点（源码逐行核对）：
//   - OpenAPI：openapi.qoder.sh（intl）/ openapi.qoder.com.cn（cn）
//   - token：dt-（设备码登录，约 30 天）/ pt-（PAT 长期，需兑换 jt- 才能打业务接口）/ jt-（短期）
//   - 签到：campaigns（CLAIM_BENEFIT + CLAIMABLE）→ claim；请求头必须带 Cosy-* 全套
//   - 额度：/api/v2/quota/usage（userQuota/addOnQuota/orgResourcePackage/dedicatedResourcePackages）
//   - 无 token 刷新：dt- 过期重走设备码登录；pt- 长期有效
//   - 风控身份（Cosy-MachineToken/Code/Type）来自闭源 runtime-info，缺失时降级基础头
//     （国际版每日 100 Credits 活动可能不下发；额度与国内版签到不受影响）
package qoder

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// Region 区域。
const (
	RegionIntl = "intl"
	RegionCN   = "cn"
)

const fetchTimeout = 15 * time.Second

// Base OpenAPI 基址。
func Base(region string) string {
	if region == RegionCN {
		return "https://openapi.qoder.com.cn"
	}
	return "https://openapi.qoder.sh"
}

// WebBase 网页基址。
func WebBase(region string) string {
	if region == RegionCN {
		return "https://qoder.cn"
	}
	return "https://qoder.com"
}

// Client Qoder 客户端。
type Client struct {
	HTTP      *http.Client
	Region    string
	Token     string // dt- / jt- / pt-
	MachineID string // UUID（每账号固定，Cosy-MachineId）
	Version   string // Cosy-Version（签到头用真实版本；回退 0.2.5）
}

func New(region, token, machineID string) *Client {
	return &Client{
		HTTP:      &http.Client{Timeout: fetchTimeout},
		Region:    region,
		Token:     strings.TrimSpace(token),
		MachineID: machineID,
		Version:   "0.2.5",
	}
}

// ─── 请求头 ───

// baseHeaders 基础头（userinfo / quota / 首次 campaigns）。
func (c *Client) baseHeaders(h http.Header) {
	h.Set("Authorization", "Bearer "+c.Token)
	h.Set("Cosy-ClientType", "10")
	h.Set("Cosy-Version", "0.3.3")
	h.Set("Cosy-MachineOS", runtime.GOOS)
	h.Set("User-Agent", "Qoder")
	h.Set("Accept", "application/json")
}

// machineOsArch 签到头用的机器架构格式（x86_64_win32 形）。
func machineOsArch() string {
	arch := runtime.GOARCH
	switch arch {
	case "amd64":
		arch = "x86_64"
	case "arm64":
		arch = "aarch64"
	}
	var plat string
	switch runtime.GOOS {
	case "windows":
		plat = "win32"
	case "darwin":
		plat = "darwin"
	default:
		plat = runtime.GOOS
	}
	return arch + "_" + plat
}

// campaignHeaders 签到完整头（基础头 + 真实版本 + 机器标识）。
func (c *Client) campaignHeaders(h http.Header) {
	c.baseHeaders(h)
	h.Set("Cosy-Version", c.Version)
	h.Set("Cosy-MachineOS", machineOsArch())
	if c.MachineID != "" {
		h.Set("Cosy-MachineId", c.MachineID)
	}
}

// exchangeHeaders PAT 兑换头（模拟官方 qodercli）。
func exchangeHeaders(h http.Header) {
	h.Set("Content-Type", "application/json")
	h.Set("Accept", "application/json")
	h.Set("User-Agent", "qodercli/1.0.0")
	h.Set("Cosy-Version", "1.0.0")
	h.Set("Cosy-ClientType", "5")
}

// ─── HTTP 基础 ───

// APIError 带状态码的错误（401/403 → 凭据失效）。
type APIError struct {
	Status int
	Msg    string
}

func (e *APIError) Error() string { return e.Msg }

// AuthDead 401/403。
func AuthDead(err error) bool {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.Status == 401 || ae.Status == 403
	}
	return false
}

func (c *Client) do(ctx context.Context, method, rawURL string, headers func(http.Header), body []byte) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, rd)
	if err != nil {
		return nil, err
	}
	if headers != nil {
		headers(req.Header)
	}
	if c.HTTP == nil {
		c.HTTP = &http.Client{Timeout: fetchTimeout}
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return data, &APIError{Status: resp.StatusCode, Msg: fmt.Sprintf("Qoder 鉴权失败（HTTP %d）", resp.StatusCode)}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet := string(data)
		if len(snippet) > 160 {
			snippet = snippet[:160]
		}
		return data, &APIError{Status: resp.StatusCode, Msg: fmt.Sprintf("HTTP %d：%s", resp.StatusCode, snippet)}
	}
	return data, nil
}

func (c *Client) getJSON(ctx context.Context, rawURL string, headers func(http.Header)) (map[string]any, error) {
	data, err := c.do(ctx, http.MethodGet, rawURL, headers, nil)
	if err != nil {
		return nil, err
	}
	return parseObj(data)
}

func parseObj(data []byte) (map[string]any, error) {
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		// 200 但非 JSON（拦截页）按失败处理，不让解码错误吞掉语义
		snippet := string(data)
		if len(snippet) > 120 {
			snippet = snippet[:120]
		}
		return nil, fmt.Errorf("响应不是 JSON：%s", snippet)
	}
	return m, nil
}

// ─── 字段工具 ───

func mget(m map[string]any, keys ...string) map[string]any {
	for _, k := range keys {
		if v, ok := m[k].(map[string]any); ok {
			return v
		}
	}
	return nil
}

func fnum(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case int64:
		return float64(x)
	case json.Number:
		f, _ := x.Float64()
		return f
	}
	return 0
}

func sstr(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func farr(v any) []any {
	if a, ok := v.([]any); ok {
		return a
	}
	return nil
}

func fobj(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

// msToISO 毫秒 epoch → ISO（<253400000000000 才解析）。
func msToISO(ms float64) string {
	if ms <= 0 || ms >= 253400000000000 {
		return ""
	}
	return time.UnixMilli(int64(ms)).UTC().Format(time.RFC3339)
}

// ─── PAT → jobToken 兑换 ───

// IsPAT token 是否 pt- 前缀。
func IsPAT(tok string) bool { return strings.HasPrefix(tok, "pt-") }

// ExchangePAT pt- 兑换 jt-（返回 token 与过期 ISO）。
func ExchangePAT(ctx context.Context, region, pat string) (string, string, error) {
	c := New(region, "", "")
	body, _ := json.Marshal(map[string]string{"personal_token": pat})
	data, err := c.do(ctx, http.MethodPost, Base(region)+"/api/v1/jobToken/exchange", exchangeHeaders, body)
	if err != nil {
		return "", "", fmt.Errorf("PAT 兑换失败：%v", err)
	}
	m, err := parseObj(data)
	if err != nil {
		return "", "", fmt.Errorf("PAT 兑换响应异常：%v", err)
	}
	jt := sstr(m["token"])
	if jt == "" {
		return "", "", errors.New("PAT 兑换未返回 job token")
	}
	return jt, msToISO(fnum(m["expires_at"])), nil
}

// ResolveToken 业务请求前解析 token：pt- 兑换 jt-，其余原样。
func (c *Client) ResolveToken(ctx context.Context) (string, error) {
	if !IsPAT(c.Token) {
		return c.Token, nil
	}
	jt, _, err := ExchangePAT(ctx, c.Region, c.Token)
	if err != nil {
		return "", err
	}
	c.Token = jt
	return jt, nil
}

// ─── 身份 ───

// Profile 用户资料。
type Profile struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Email    string `json:"email"`
	Username string `json:"username"`
}

// DisplayName 显示名优先级：nickname > username > email。
func (p Profile) DisplayName() string {
	for _, v := range []string{p.Name, p.Username, p.Email, p.ID} {
		if v != "" {
			return v
		}
	}
	return ""
}

// UserInfo GET /api/v1/userinfo。
func (c *Client) UserInfo(ctx context.Context) (*Profile, error) {
	if _, err := c.ResolveToken(ctx); err != nil {
		return nil, err
	}
	m, err := c.getJSON(ctx, Base(c.Region)+"/api/v1/userinfo", c.baseHeaders)
	if err != nil {
		return nil, err
	}
	p := &Profile{
		ID:       sstr(m["id"]),
		Name:     firstNonEmpty(sstr(m["nickname"]), sstr(m["name"]), sstr(m["username"])),
		Email:    sstr(m["email"]),
		Username: sstr(m["username"]),
	}
	if p.ID == "" {
		return nil, errors.New("userinfo 未返回用户 id")
	}
	return p, nil
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// ─── 签到 ───

// Campaign 签到活动。
type Campaign struct {
	ID          string
	Key         string
	ActionType  string
	ClaimStatus string
	BenefitAmt  float64
}

// CampaignPage campaigns 响应。
type CampaignPage struct {
	UID       string
	Campaigns []Campaign
}

// FetchCampaigns 拉取签到活动列表。
func (c *Client) FetchCampaigns(ctx context.Context) (*CampaignPage, error) {
	if _, err := c.ResolveToken(ctx); err != nil {
		return nil, err
	}
	m, err := c.getJSON(ctx, Base(c.Region)+"/sash/api/v1/me/campaigns?clientType=10", c.campaignHeaders)
	if err != nil {
		return nil, err
	}
	page := &CampaignPage{UID: sstr(m["uid"])}
	for _, it := range farr(m["campaigns"]) {
		o := fobj(it)
		if o == nil {
			continue
		}
		camp := Campaign{
			ID:          sstr(o["campaignId"]),
			Key:         sstr(o["campaignKey"]),
			ActionType:  sstr(o["actionType"]),
			ClaimStatus: sstr(o["claimStatus"]),
		}
		if b := fobj(o["benefit"]); b != nil {
			camp.BenefitAmt = fnum(b["amount"])
		}
		page.Campaigns = append(page.Campaigns, camp)
	}
	return page, nil
}

// CheckinResult 签到结果。
type CheckinResult struct {
	Status  string // checked-in / already / no-activity / failed
	Message string
	Amount  float64
}

// Checkin 完整签到流程（campaigns 两次拉取：第一次无风控头拿 uid，第二次带完整头；
// 国际版只有带机器头的第二次才会出现每日积分活动）。
func (c *Client) Checkin(ctx context.Context) (*CheckinResult, error) {
	page, err := c.FetchCampaigns(ctx)
	if err != nil {
		return nil, err
	}
	var claimable []Campaign
	hasBenefit := false
	for _, cp := range page.Campaigns {
		if cp.ActionType == "CLAIM_BENEFIT" {
			hasBenefit = true
			if cp.ClaimStatus == "CLAIMABLE" {
				claimable = append(claimable, cp)
			}
		}
	}
	if !hasBenefit {
		return &CheckinResult{Status: "no-activity",
			Message: "暂无每日领取活动（国际版需要设备风控身份；同设备每天限领一次）"}, nil
	}
	if len(claimable) == 0 {
		return &CheckinResult{Status: "already", Message: "今日已领取"}, nil
	}
	total := 0.0
	var msgs []string
	for _, cp := range claimable {
		data, err := c.do(ctx, http.MethodPost,
			Base(c.Region)+"/sash/api/v1/me/campaigns/"+url.PathEscape(cp.ID)+"/claim",
			c.campaignHeaders, nil)
		if err != nil {
			msgs = append(msgs, cp.Key+": "+err.Error())
			continue
		}
		amount := cp.BenefitAmt
		if m, perr := parseObj(data); perr == nil {
			if b := fobj(m["benefit"]); b != nil && fnum(b["amount"]) > 0 {
				amount = fnum(b["amount"])
			}
		}
		total += amount
	}
	if len(msgs) == len(claimable) {
		return &CheckinResult{Status: "failed", Message: strings.Join(msgs, "；")}, nil
	}
	msg := fmt.Sprintf("领取成功 +%.0f Credits", total)
	if len(msgs) > 0 {
		msg += "（部分失败：" + strings.Join(msgs, "；") + "）"
	}
	return &CheckinResult{Status: "checked-in", Message: msg, Amount: total}, nil
}

// ─── 额度 ───

// Part 额度部件。
type Part struct {
	Name      string
	Total     float64
	Used      float64
	Remaining float64
	ExpiresAt string
	Recurring bool
}

// Quota 额度聚合。
type Quota struct {
	Total     float64
	Used      float64
	Remaining float64
	Exceeded  bool
	ExpiresAt string
	Parts     []Part
}

func quotaPart(name string, m map[string]any, recurring bool) (Part, bool) {
	if m == nil {
		return Part{}, false
	}
	p := Part{Name: name, Recurring: recurring,
		Total: fnum(m["total"]), Used: fnum(m["used"]), Remaining: fnum(m["remaining"])}
	if e := msToISO(fnum(m["expiresAt"])); e != "" {
		p.ExpiresAt = e[:10]
	}
	return p, true
}

// FetchQuota GET /api/v2/quota/usage（聚合 + 专属资源包）。
func (c *Client) FetchQuota(ctx context.Context) (*Quota, error) {
	if _, err := c.ResolveToken(ctx); err != nil {
		return nil, err
	}
	m, err := c.getJSON(ctx, Base(c.Region)+"/api/v2/quota/usage", c.baseHeaders)
	if err != nil {
		return nil, err
	}
	q := &Quota{Exceeded: m["isQuotaExceeded"] == true}
	add := func(p Part, ok bool) {
		if !ok {
			return
		}
		q.Parts = append(q.Parts, p)
		q.Total += p.Total
		q.Used += p.Used
		q.Remaining += p.Remaining
	}
	add(quotaPart("套餐额度", mget(m, "userQuota"), true))
	add(quotaPart("附加额度", mget(m, "addOnQuota"), false))
	add(quotaPart("组织资源包", mget(m, "orgResourcePackage"), false))
	if e := msToISO(fnum(m["expiresAt"])); e != "" {
		q.ExpiresAt = e
	}
	for _, it := range farr(m["dedicatedResourcePackages"]) {
		o := fobj(it)
		if o == nil || o["available"] == false || sstr(o["status"]) != "QUOTA_DETAIL_STATUS_ACTIVE" {
			continue
		}
		p := Part{Name: dedicatedName(o) + "（限定模型）",
			Total: fnum(o["total"]), Used: fnum(o["used"]), Remaining: fnum(o["remaining"])}
		if e := msToISO(fnum(o["expiresAt"])); e != "" {
			p.ExpiresAt = e[:10]
		}
		q.Parts = append(q.Parts, p)
		q.Total += p.Total
		q.Used += p.Used
		q.Remaining += p.Remaining
	}
	q.Total = round2(q.Total)
	q.Used = round2(q.Used)
	q.Remaining = round2(q.Remaining)
	if q.Remaining <= 0 {
		q.Exceeded = true
	}
	return q, nil
}

// dedicatedName displayLabels 里 dimension=title 的 valueI18n["zh-CN"]（回落 value/name）。
func dedicatedName(o map[string]any) string {
	for _, it := range farr(o["displayLabels"]) {
		l := fobj(it)
		if l == nil || sstr(l["dimension"]) != "title" {
			continue
		}
		if i18n := fobj(l["valueI18n"]); i18n != nil {
			if v := sstr(i18n["zh-CN"]); v != "" {
				return v
			}
		}
		if v := sstr(l["value"]); v != "" {
			return v
		}
	}
	return firstNonEmpty(sstr(o["name"]), "专属资源包")
}

func round2(v float64) float64 {
	if v >= 0 {
		return float64(int64(v*100+0.5)) / 100
	}
	return float64(int64(v*100-0.5)) / 100
}

// ─── 设备码登录（PKCE） ───

// DeviceLoginStart 设备码登录初始化。
type DeviceLoginStart struct {
	AuthorizeURL string // 浏览器打开
	Verifier     string // 轮询时回传
	Nonce        string
}

// b64url 标准 base64url（无 padding）。
func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func uuidV4() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// StartDeviceLogin 生成设备码登录会话（5 分钟有效）。
func StartDeviceLogin(region string) (*DeviceLoginStart, error) {
	vb := make([]byte, 32)
	if _, err := rand.Read(vb); err != nil {
		return nil, err
	}
	verifier := b64url(vb)
	sum := sha256.Sum256([]byte(verifier))
	nonce := uuidV4()
	machine := uuidV4()
	u := WebBase(region) + "/device/selectAccounts?challenge=" + b64url(sum[:]) +
		"&challenge_method=S256&machine_id=" + machine + "&nonce=" + nonce
	return &DeviceLoginStart{AuthorizeURL: u, Verifier: verifier, Nonce: nonce}, nil
}

// DeviceToken 设备码登录结果。
type DeviceToken struct {
	Token        string // dt-
	UID          string
	RefreshToken string
	ExpiresAt    string
}

// PollDeviceLogin 轮询设备码（202/404 = pending，返回 nil,nil；200 = 成功）。≥2 秒间隔由调用方控制。
func PollDeviceLogin(ctx context.Context, region, nonce, verifier string) (*DeviceToken, error) {
	c := New(region, "", "")
	u := Base(region) + "/api/v1/deviceToken/poll?nonce=" + url.QueryEscape(nonce) +
		"&verifier=" + url.QueryEscape(verifier) + "&challenge_method=S256"
	data, err := c.do(ctx, http.MethodGet, u, func(h http.Header) {
		h.Set("Accept", "application/json")
		h.Set("User-Agent", "Go-http-client/2.0")
	}, nil)
	if err != nil {
		var ae *APIError
		if errors.As(err, &ae) && (ae.Status == 202 || ae.Status == 404) {
			return nil, nil // pending
		}
		return nil, err
	}
	m, err := parseObj(data)
	if err != nil {
		return nil, err
	}
	tok := sstr(m["token"])
	if tok == "" {
		return nil, nil // 无 token 视为 pending
	}
	dt := &DeviceToken{
		Token:        tok,
		UID:          sstr(m["user_id"]),
		RefreshToken: firstNonEmpty(sstr(m["refresh_token"]), sstr(m["refreshToken"])),
		ExpiresAt:    sstr(m["expires_at"]),
	}
	if in := fnum(m["expires_in"]); in > 0 {
		dt.ExpiresAt = time.Now().Add(time.Duration(in) * time.Second).UTC().Format(time.RFC3339)
	}
	return dt, nil
}

// ─── 本机 IDE token 扫描（localDetect 移植：≤5 层、≤4000 文件、≤6s、≤1.5MB/文件） ───

var tokenRe = regexp.MustCompile(`\b(?:dt|pt)-[A-Za-z0-9_-]{16,}\b`)

// ScanLocalTokens 扫描本机 Qoder IDE / CLI 数据目录里的 dt-/pt- token。
// 返回去重 token 列表与扫描位置说明。
func ScanLocalTokens() (tokens []string, sources []string, notes []string) {
	dirs := candidateDirs()
	deadline := time.Now().Add(6 * time.Second)
	seen := map[string]bool{}
	for _, d := range dirs {
		if fi, err := os.Stat(d); err != nil || !fi.IsDir() {
			continue
		}
		sources = append(sources, d)
		count := 0
		var walk func(dir string, depth int)
		walk = func(dir string, depth int) {
			if depth > 5 || count > 4000 || time.Now().After(deadline) {
				return
			}
			ents, err := os.ReadDir(dir)
			if err != nil {
				return
			}
			for _, e := range ents {
				if count > 4000 || time.Now().After(deadline) {
					return
				}
				p := filepath.Join(dir, e.Name())
				if e.IsDir() {
					walk(p, depth+1)
					continue
				}
				count++
				fi, err := e.Info()
				if err != nil || fi.Size() > 1536*1024 || fi.Size() == 0 {
					continue
				}
				data, err := os.ReadFile(p)
				if err != nil {
					continue
				}
				for _, m := range tokenRe.FindAllString(string(data), -1) {
					if !seen[m] {
						seen[m] = true
						tokens = append(tokens, m)
					}
				}
			}
		}
		walk(d, 0)
		if count > 4000 {
			notes = append(notes, filepath.Base(d)+"：文件数超限，已截断")
		}
	}
	return tokens, sources, notes
}

// candidateDirs 本机 Qoder 安装的数据目录候选。
func candidateDirs() []string {
	var out []string
	if cfg, err := os.UserConfigDir(); err == nil {
		out = append(out, filepath.Join(cfg, "Qoder"))
	}
	if home, err := os.UserHomeDir(); err == nil {
		out = append(out, filepath.Join(home, ".qoder"))
	}
	return out
}
