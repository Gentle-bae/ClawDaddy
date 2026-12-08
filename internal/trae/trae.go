package trae

// ─── Trae 本机凭据读取（storage.json） + 客户端（签到/额度） ───

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const traeAPI = "https://api.trae.cn"

const authKey = "iCubeAuthInfo://icube.cloudide"
const dcPrefix = "iCubeAuthInfo://icube-dc:"

var appNames = []string{"Trae CN", "Trae", "TRAE SOLO CN", "TRAE SOLO"}

// AppDataRoot %APPDATA%。
func AppDataRoot() string {
	if v := strings.TrimSpace(os.Getenv("APPDATA")); v != "" {
		return v
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "AppData", "Roaming")
}

// DataDir 本机 Trae 数据目录（第一个含 storage.json 的），没有返回空。
func DataDir(custom string) string {
	if custom != "" {
		if _, err := os.Stat(filepath.Join(custom, "User", "globalStorage", "storage.json")); err == nil {
			return custom
		}
		return ""
	}
	root := AppDataRoot()
	for _, name := range appNames {
		file := filepath.Join(root, name, "User", "globalStorage", "storage.json")
		if _, err := os.Stat(file); err == nil {
			return filepath.Dir(filepath.Dir(filepath.Dir(file)))
		}
	}
	return ""
}

// LiveAuth 解出客户端当前登录的完整凭据；未登录/解不开返回 nil。
type LiveAuth struct {
	DataDir   string
	DeviceID  string
	Token     string
	UID       string
	Name      string
	Email     string
	Host      string
	IsIntl    bool
	ExpiresAt string
}

func deviceIdOf(storage map[string]any) string {
	for key := range storage {
		if !strings.HasPrefix(key, dcPrefix) {
			continue
		}
		id := key[len(dcPrefix):]
		if len(id) >= 8 && regexp.MustCompile(`^[0-9]+$`).MatchString(id) {
			return id
		}
	}
	return ""
}

// uidFromJwt：Cloud-IDE-JWT 的 payload.data.id。
func uidFromJwt(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return ""
	}
	b64 := strings.NewReplacer("-", "+", "_", "/").Replace(parts[1])
	if pad := len(b64) % 4; pad != 0 {
		b64 += strings.Repeat("=", 4-pad)
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return ""
	}
	var payload struct {
		Data struct {
			ID any `json:"id"`
		} `json:"data"`
		Exp int64 `json:"exp"`
	}
	if json.Unmarshal(raw, &payload) != nil {
		return ""
	}
	switch v := payload.Data.ID.(type) {
	case string:
		return v
	case float64:
		return fmt.Sprintf("%d", int64(v))
	}
	return ""
}

func jwtExp(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return ""
	}
	b64 := strings.NewReplacer("-", "+", "_", "/").Replace(parts[1])
	if pad := len(b64) % 4; pad != 0 {
		b64 += strings.Repeat("=", 4-pad)
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return ""
	}
	var payload struct {
		Exp int64 `json:"exp"`
	}
	if json.Unmarshal(raw, &payload) != nil || payload.Exp <= 0 {
		return ""
	}
	return time.Unix(payload.Exp, 0).UTC().Format(time.RFC3339)
}

// ReadLive 读 Trae 客户端当前登录（storage.json → tc 解密）。
func ReadLive(customDir string) (*LiveAuth, error) {
	dir := DataDir(customDir)
	if dir == "" {
		return nil, fmt.Errorf("未找到本机 Trae 数据目录（%s 下无 Trae CN/Trae/TRAE SOLO）", AppDataRoot())
	}
	data, err := os.ReadFile(filepath.Join(dir, "User", "globalStorage", "storage.json"))
	if err != nil {
		return nil, fmt.Errorf("storage.json 读取失败：%v", err)
	}
	var storage map[string]any
	if json.Unmarshal(data, &storage) != nil {
		return nil, fmt.Errorf("storage.json 解析失败")
	}
	b64, _ := storage[authKey].(string)
	auth := TcDecrypt(b64)
	if auth == nil {
		return nil, fmt.Errorf("Trae 登录信封解密失败（未登录或版本变更）")
	}
	token, _ := auth["token"].(string)
	if strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("Trae 登录信封里没有 token")
	}
	host, _ := auth["host"].(string)
	isIntl := host != "" && !regexp.MustCompile(`(^|\.)trae\.cn$`).MatchString(host)
	out := &LiveAuth{
		DataDir:   dir,
		DeviceID:  deviceIdOf(storage),
		Token:     token,
		Host:      host,
		IsIntl:    isIntl,
		UID:       uidFromJwt(token),
		ExpiresAt: jwtExp(token),
	}
	if acc, ok := auth["account"].(map[string]any); ok {
		out.Name, _ = acc["username"].(string)
		out.Email, _ = acc["email"].(string)
	}
	if out.UID == "" {
		out.UID = strAny(auth["userId"])
	}
	return out, nil
}

func strAny(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return fmt.Sprintf("%d", int64(t))
	}
	return ""
}

// ─── 设备指纹派生（与 JS seeded 一致） ───

func seeded(seed, salt string, n int) []byte {
	prefix := salt + ":" + seed
	var out []byte
	counter := 0
	for len(out) < n {
		h := sha256.Sum256([]byte(fmt.Sprintf("%s:%d", prefix, counter)))
		out = append(out, h[:]...)
		counter++
	}
	return out[:n]
}

func hexUpper(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, v := range b {
		out = append(out, digits[v>>4], digits[v&0x0f])
	}
	return string(out)
}

// Device 派生设备指纹（attempt>0 用于 9074 轮换重试）。
type Device struct {
	DeviceID     string
	MarketUserID string
	SessionID    string
}

func uuidOf(h []byte) string {
	b := append([]byte{}, h...)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	hx := hexUpper(b)
	return hx[0:8] + "-" + hx[8:12] + "-" + hx[12:16] + "-" + hx[16:20] + "-" + hx[20:32]
}

func deriveDevice(uid, storedDeviceID string, attempt int) Device {
	if attempt == 0 && regexp.MustCompile(`^\d{8,}$`).MatchString(storedDeviceID) {
		m := seeded(uid, "market:0", 16)
		return Device{
			DeviceID:     storedDeviceID,
			MarketUserID: uuidOf(m),
			SessionID:    hexUpper(seeded(uid, "sess", 32)),
		}
	}
	d := seeded(uid, fmt.Sprintf("devid:%d", attempt), 15)
	var sb strings.Builder
	for _, b := range d {
		sb.WriteByte(byte(48 + b%10))
	}
	return Device{
		DeviceID:     sb.String(),
		MarketUserID: uuidOf(seeded(uid, fmt.Sprintf("market:%d", attempt), 16)),
		SessionID:    hexUpper(seeded(uid, "sess", 32)),
	}
}

// Account 客户端账号参数。
type Account struct {
	ID       string
	Token    string
	UID      string
	Name     string
	DeviceID string // 本机导入的真机设备号（首账号用）
	IsIntl   bool
	Primary  bool // 同机多账号：真机号只给该设备的首账号
}

func (a *Account) headers(dev Device) map[string]string {
	token := strings.TrimSpace(a.Token)
	if !strings.HasPrefix(token, "Cloud-IDE-JWT ") {
		token = "Cloud-IDE-JWT " + token
	}
	platform := "windows"
	if os.Getenv("TRAEDBG") == "linux" {
		platform = "linux"
	}
	return map[string]string{
		"accept":             "*/*",
		"accept-language":    "zh-CN",
		"authorization":      token,
		"content-type":       "application/json",
		"user-agent":         "VSCode 1.107.1 (TRAE SOLO CN)",
		"x-market-client-id": "VSCode 1.107.1",
		"x-market-user-id":   dev.MarketUserID,
		"x-user-region":      "CN",
		"x-device-id":        dev.DeviceID,
		"x-lgw-req-sdk-type": "3",
		"package-type":       "stable_cn",
		"x-request-id":       hexUpper(randBytes(16)),
		"x-lscbd-aid":        "787976",
		"x-lscbd-platform":   platform,
		"app-version":        "0.1.45",
		"x-tt-trace-id":      "00-" + hexUpper(randBytes(8)) + "-01",
		"vscode-sessionid":   dev.SessionID,
	}
}

var errAuth = fmt.Errorf("Trae 登录凭据已失效，请在 Trae 客户端重新登录后重新本机导入")

func postJSON(ctx context.Context, url string, a *Account, attempt int, storedDevID *string, body string) (int, map[string]any, error) {
	if a.IsIntl {
		return 0, nil, fmt.Errorf("Trae 国际版客户端（trae.ai）账号不受支持：Trae 线仅对接国内版 api.trae.cn，额度与签到不可用（非凭据失效）")
	}
	uid := a.UID
	if uid == "" {
		uid = uidFromJwt(a.Token)
	}
	if uid == "" {
		uid = "anonymous"
	}
	var stored string
	if storedDevID != nil {
		stored = *storedDevID
	} else if a.Primary {
		stored = a.DeviceID
	}
	dev := deriveDevice(uid, stored, attempt)
	req, err := http.NewRequestWithContext(ctx, "POST", url, strings.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	for k, v := range a.headers(dev) {
		req.Header.Set(k, v)
	}
	client := &http.Client{Timeout: 30 * time.Second}
	res, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return res.StatusCode, nil, err
	}
	var m map[string]any
	json.Unmarshal(data, &m) // 宽容：非 JSON 保留 nil
	return res.StatusCode, m, nil
}

// findField 深挖 data/result 信封里的字段（最多 2 层）。
func findField(m map[string]any, key string, depth int) any {
	if m == nil || depth > 2 {
		return nil
	}
	if v, ok := m[key]; ok {
		return v
	}
	for _, k := range []string{"data", "result", "Result"} {
		if child, ok := m[k].(map[string]any); ok {
			if v := findField(child, key, depth+1); v != nil {
				return v
			}
		}
	}
	return nil
}

func fieldBool(m map[string]any, key string) bool {
	switch v := findField(m, key, 0).(type) {
	case bool:
		return v
	case float64:
		return v == 1
	}
	return false
}

func fieldNum(m map[string]any, keys ...string) float64 {
	for _, k := range keys {
		if v, ok := findField(m, k, 0).(float64); ok {
			return v
		}
	}
	return 0
}

func fieldStr(m map[string]any, key string) string {
	if v, ok := findField(m, key, 0).(string); ok {
		return v
	}
	return ""
}

// CheckinResult 签到结果。
type CheckinResult struct {
	Status  string  `json:"status"` // checked-in / already / no-activity / failed
	Message string  `json:"message"`
	Amount  float64 `json:"amount"`
}

var alreadyMsgRe = regexp.MustCompile(`已经签到|已签到|already.*sign`)

const defaultDailyCredits = 100

// Checkin 每日签到（status → claim；9074 换派生设备号重试 3 次）。
func (a *Account) Checkin(ctx context.Context) (*CheckinResult, error) {
	st, body, err := postJSON(ctx, traeAPI+"/trae/api/v2/ug/checkin_credits/status", a, 0, nil, "{}")
	if err != nil {
		return nil, err
	}
	if st == 401 {
		return nil, errAuth
	}
	if body == nil {
		return nil, fmt.Errorf("Trae 接口返回无法解析（HTTP %d）", st)
	}
	code := codeOf(body)
	if code != 0 && code != nil {
		msg := strOf(body["message"])
		if alreadyMsgRe.MatchString(msg) {
			return &CheckinResult{Status: "already", Message: withCode(firstNonEmpty(msg, "今天已签到"), code)}, nil
		}
		if f, ok := code.(float64); ok && f == 9074 {
			return a.claimWithRetry(ctx)
		}
		return &CheckinResult{Status: "failed", Message: withCode(firstNonEmpty(msg, fmt.Sprintf("code %v", code)), code)}, nil
	}
	if fieldBool(body, "checked_in") {
		return &CheckinResult{Status: "already", Message: "今天已签到"}, nil
	}
	expected := fieldNum(body, "credits", "extra_credits")
	if expected == 0 {
		expected = defaultDailyCredits
	}
	return a.claimWithRetryExpected(ctx, expected)
}

func (a *Account) claimWithRetry(ctx context.Context) (*CheckinResult, error) {
	return a.claimWithRetryExpected(ctx, defaultDailyCredits)
}

var backoff = []time.Duration{0, 3 * time.Second, 8 * time.Second, 15 * time.Second}

func (a *Account) claimWithRetryExpected(ctx context.Context, expected float64) (*CheckinResult, error) {
	var code any
	var msg string
	var body map[string]any
	for attempt, wait := range backoff {
		if wait > 0 {
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		st, b, err := postJSON(ctx, traeAPI+"/trae/api/v2/ug/checkin_credits/claim", a, attempt, nil, "{}")
		if err != nil {
			return nil, err
		}
		if st == 401 {
			return nil, errAuth
		}
		body = b
		if b == nil {
			return nil, fmt.Errorf("Trae 接口返回无法解析（HTTP %d）", st)
		}
		code = codeOf(b)
		msg = strOf(b["message"])
		f, isNum := code.(float64)
		if !(isNum && f == 9074) {
			break
		}
	}
	f, isNum := code.(float64)
	if code != nil && (!isNum || f != 0) {
		if alreadyMsgRe.MatchString(msg) {
			return &CheckinResult{Status: "already", Message: withCode(firstNonEmpty(msg, "今天已签到"), code)}, nil
		}
		return &CheckinResult{Status: "failed", Message: withCode(firstNonEmpty(msg, fmt.Sprintf("code %v", code)), code)}, nil
	}
	claimed := fieldNum(body, "credits")
	if claimed == 0 {
		claimed = expected
	}
	return &CheckinResult{Status: "checked-in", Amount: claimed, Message: fmt.Sprintf("签到成功，+%.0f 积分", claimed)}, nil
}

func codeOf(m map[string]any) any {
	if v, ok := m["code"]; ok {
		return v
	}
	return nil
}

func strOf(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func withCode(message string, code any) string {
	if f, ok := code.(float64); ok && f != 0 {
		return fmt.Sprintf("%s（code %s）", message, trimFloat(f))
	}
	return message
}

func trimFloat(f float64) string {
	if f == float64(int64(f)) {
		return fmt.Sprintf("%d", int64(f))
	}
	return fmt.Sprintf("%v", f)
}

// ─── 额度 ───

// QuotaPart 权益包（按名称归并后的一条）。
type QuotaPart struct {
	Name      string  `json:"name"`
	Total     float64 `json:"total"`
	Used      float64 `json:"used"`
	Remaining float64 `json:"remaining"`
	ExpiresAt string  `json:"expires_at,omitempty"`
	Recurring bool    `json:"recurring"`
	Unit      string  `json:"unit"`
}

// Quota 额度汇总。
type Quota struct {
	Total     float64     `json:"total"`
	Used      float64     `json:"used"`
	Remaining float64     `json:"remaining"`
	Plan      string      `json:"plan,omitempty"`
	PlanExpAt string      `json:"plan_expires_at,omitempty"`
	Parts     []QuotaPart `json:"parts"`
}

func isoMs(v any) string {
	n, ok := v.(float64)
	if !ok || n <= 0 {
		return ""
	}
	ms := n
	if n < 1e11 {
		ms = n * 1000
	}
	return time.UnixMilli(int64(ms)).UTC().Format(time.RFC3339)
}

// Quota 额度（ide_user_ent_usage 权益包列表 + usage_summary）。
func (a *Account) Quota(ctx context.Context) (*Quota, error) {
	st, body, err := postJSON(ctx, traeAPI+"/trae/api/v2/pay/ide_user_ent_usage", a, 0, nil, `{"require_usage":true,"req_source":2}`)
	if err != nil {
		return nil, err
	}
	if st == 401 {
		return nil, errAuth
	}
	if body == nil {
		return nil, fmt.Errorf("Trae 额度接口返回无法解析（HTTP %d）", st)
	}
	if code := codeOf(body); code != nil {
		if f, ok := code.(float64); ok && f != 0 {
			return nil, fmt.Errorf("Trae 额度接口返回错误：%s", withCode(strOf(body["message"]), code))
		}
	}
	packs, _ := findField(body, "user_entitlement_pack_list", 0).([]any)
	byName := map[string]*QuotaPart{}
	var order []string
	var total, used float64
	for _, it := range packs {
		pk, ok := it.(map[string]any)
		if !ok {
			continue
		}
		base, _ := pk["entitlement_base_info"].(map[string]any)
		quota, _ := base["quota"].(map[string]any)
		limit, _ := quota["credits_limit"].(float64)
		if limit <= 0 {
			continue
		}
		spent := fieldNum(pk, "credits_amount")
		prodID, _ := base["product_id"].(float64)
		isWork := prodID == 209
		name := firstNonEmpty(strOf(pk["group_name"]), strOf(pk["display_desc"]), workOrGeneric(isWork))
		exp := firstNonEmpty(isoMs(pk["expire_time"]), isoMs(base["end_time"]))
		if prev, ok := byName[name]; ok {
			prev.Total += limit
			prev.Used += spent
			if exp != "" && (prev.ExpiresAt == "" || exp < prev.ExpiresAt) {
				prev.ExpiresAt = exp
			}
		} else {
			byName[name] = &QuotaPart{Name: name, Total: limit, Used: spent, ExpiresAt: exp, Recurring: !isWork, Unit: "积分"}
			order = append(order, name)
		}
		total += limit
		used += spent
	}
	if summary, ok := body["usage_summary"].(map[string]any); ok {
		if t := fieldNum(summary, "total_amount"); t > 0 {
			total = t
			used = fieldNum(summary, "consumed_amount")
		}
	}
	q := &Quota{Total: round2(total), Used: round2(used), Remaining: round2(maxF(total-used, 0))}
	for _, name := range order {
		p := byName[name]
		p.Remaining = round2(maxF(p.Total-p.Used, 0))
		p.Total = round2(p.Total)
		p.Used = round2(p.Used)
		q.Parts = append(q.Parts, *p)
	}
	// remaining 降序
	for i := 1; i < len(q.Parts); i++ {
		for j := i; j > 0 && q.Parts[j].Remaining > q.Parts[j-1].Remaining; j-- {
			q.Parts[j], q.Parts[j-1] = q.Parts[j-1], q.Parts[j]
		}
	}
	if plan := a.planName(ctx); plan != nil {
		q.Plan = plan.name
		q.PlanExpAt = plan.expiresAt
	}
	return q, nil
}

type planInfo struct {
	name      string
	expiresAt string
}

func (a *Account) planName(ctx context.Context) *planInfo {
	st, body, err := postJSON(ctx, traeAPI+"/trae/api/v2/pay/ide_user_pay_status", a, 0, nil, `{"req_source":2}`)
	if err != nil || st != 200 || body == nil {
		return nil
	}
	if code := codeOf(body); code != nil {
		if f, ok := code.(float64); ok && f != 0 {
			return nil
		}
	}
	name := fieldStr(body, "user_pay_identity_str")
	exp := firstNonEmpty(isoMs(findField(body, "end_time", 0)), isoMs(findField(body, "next_billing_time", 0)))
	if name == "" && exp == "" {
		return nil
	}
	return &planInfo{name: name, expiresAt: exp}
}

func workOrGeneric(isWork bool) string {
	if isWork {
		return "Work 积分"
	}
	return "通用积分"
}

// Verify 本地自证（JWT 含 uid 与到期时间，不需网络）。
func Verify(token string) (uid string, err error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return "", fmt.Errorf("不是 Trae 的 Cloud-IDE-JWT token")
	}
	uid = uidFromJwt(token)
	if uid == "" {
		return "", fmt.Errorf("Trae token 里缺少用户 id")
	}
	if exp := jwtExp(token); exp != "" {
		if t, e := time.Parse(time.RFC3339, exp); e == nil && t.Before(time.Now()) {
			return "", fmt.Errorf("这个 Trae token 已于 %s 过期，请到 Trae 客户端重新登录后重新导入", t.Local().Format("2006-01-02 15:04"))
		}
	}
	return uid, nil
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	// crypto/rand 由调用侧 ensureSeed 注入；这里用确定性来源也可（服务端不校验随机性）
	seed := time.Now().UnixNano()
	for i := range b {
		seed = seed*6364136223846793005 + 1442695040888963407
		b[i] = byte(seed >> 33)
	}
	return b
}

func round2(n float64) float64 {
	return float64(int64(n*100+0.5)) / 100
}

func maxF(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
