package webline

// ─── 讯飞 Loomy（loomyad.xunfei.cn 积分 + account.xfinfr.com HMAC 认证） ───
//
// 签名（照抄 loomyAuth.js）：stringToSign = METHOD\nescapedPath\n\ncontentMD5\ncontentType\ndate\nnonce\n\n\n
// signature = base64(HMAC-SHA1(AccessKeySecret, stringToSign))；Authorization = "account <KeyId>:<sig>"。
// 积分请求头名就是 token（不是 Authorization/Bearer）。积分 base 必须是 loomyad.xunfei.cn
// （测试域 ossptest.voicecloud.cn 会话表独立，恒 100002）。

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const loomyPointsBase = "https://loomyad.xunfei.cn"
const loomyAuthBase = "https://account.xfinfr.com"

const (
	loomyAppID       = "GM3LOOMY"
	loomyAccessKeyID = "2thryby66wxi53sk"
	loomyAccessKey   = "zsak6eadrbawz683wf5r3m2snrwj868r"
)

// LoomyClient Loomy 客户端（session token）。
type LoomyClient struct {
	Session string
}

// contentMD5 base64(MD5(body))；空 body → ”。
func contentMD5(body string) string {
	if body == "" {
		return ""
	}
	sum := md5.Sum([]byte(body))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// escapedPath RFC3986 全保留转义（! ' ( ) * → %21 %27 %28 %29 %2A）。
func escapedPath(p string) string {
	seg := strings.Split(p, "/")
	for i, s := range seg {
		e := url.QueryEscape(s)
		e = strings.NewReplacer("%21", "!").Replace(e) // Go QueryEscape 已保留部分字符，统一按 RFC3986 重写
		e = strings.NewReplacer("+", "%20", "!", "%21", "'", "%27", "(", "%28", ")", "%29", "*", "%2A").Replace(e)
		seg[i] = e
	}
	return strings.Join(seg, "/")
}

// loomySignedHeaders 认证层签名头。
func loomySignedHeaders(method, path, body, contentType string) http.Header {
	h := http.Header{}
	date := time.Now().UTC().Format(http.TimeFormat)
	nonce := fmt.Sprintf("%x", time.Now().UnixNano()) + "-" + fmt.Sprintf("%d", time.Now().UnixNano()%100000)
	md5b64 := contentMD5(body)
	sts := strings.Join([]string{
		strings.ToUpper(method), escapedPath(path), "", md5b64, contentType, date, nonce, "", "",
	}, "\n")
	mac := hmac.New(sha1.New, []byte(loomyAccessKey))
	mac.Write([]byte(sts))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	h.Set("Authorization", "account "+loomyAccessKeyID+":"+sig)
	h.Set("Date", date)
	h.Set("Nonce", nonce)
	h.Set("Content-Type", contentType)
	h.Set("Accept", "application/json")
	if md5b64 != "" {
		h.Set("Content-MD5", md5b64)
	}
	return h
}

// loomyBody 认证层请求体形状。
func loomyBody(param map[string]any) string {
	trace := fmt.Sprintf("%d%d", time.Now().UnixNano(), time.Now().UnixNano()%100000)
	full := map[string]any{
		"base": map[string]any{
			"appid": loomyAppID, "modelid": "Web", "version": "1.0.0",
			"devid": "web", "ua": "Loomy|Desktop|Electron|Windows",
			"traceid": strings.ReplaceAll(trace, "-", ""),
		},
		"param": param,
	}
	b, _ := json.Marshal(full)
	return string(b)
}

// loomyEnvelope 解析认证层信封：code==='000000' 成功；'100002'/'020002' 会话失效。
func loomyEnvelope(m map[string]any) (map[string]any, error) {
	code := sstr(m["code"])
	switch code {
	case "000000", "0", "":
		if f := fnum(m["code"]); f != 0 && f != 200 && code == "" {
			return nil, fmt.Errorf("认证层业务错误（code=%v %v）", m["code"], m["desc"])
		}
	}
	if code == "100002" || code == "020002" {
		return nil, errors.New("Loomy 会话已失效（code " + code + "），请重新登录")
	}
	if code != "000000" && code != "0" && code != "" {
		return nil, fmt.Errorf("认证层业务错误（code=%s %s）", code, firstNonEmpty(sstr(m["desc"]), sstr(m["message"])))
	}
	d := mget(m, "data")
	if d == nil {
		d = map[string]any{}
	}
	return d, nil
}

// loomyAuthPost 认证层 POST。
func loomyAuthPost(ctx context.Context, path string, param map[string]any) (map[string]any, error) {
	body := loomyBody(param)
	h := loomySignedHeaders(http.MethodPost, path, body, "application/json")
	return postJSON(ctx, loomyAuthBase+path, func(hh http.Header) { copyHeader(hh, h) }, json.RawMessage(body))
}

func copyHeader(dst, src http.Header) {
	for k, vs := range src {
		for _, v := range vs {
			dst.Set(k, v)
		}
	}
}

// VerifyLoomy 会话验证便捷函数（core 导入用）。
func VerifyLoomy(ctx context.Context, session string) (userID, phone, nickname string, err error) {
	return (&LoomyClient{Session: session}).BaseInfo(ctx)
}

// LoomyBaseInfo baseInfo（会话真伪基准）。
func (c *LoomyClient) BaseInfo(ctx context.Context) (userID, phone, nickname string, err error) {
	m, err := loomyAuthPost(ctx, "/userinfo/query/baseInfo", map[string]any{"session": c.Session})
	if err != nil {
		return "", "", "", err
	}
	d, err := loomyEnvelope(m)
	if err != nil {
		return "", "", "", err
	}
	return sstr(d["userid"]), sstr(d["phone"]), sstr(d["nickname"]), nil
}

// loomyPointsHeaders 积分层头（头名就是 token）。
func (c *LoomyClient) loomyPointsHeaders(h http.Header) {
	h.Set("token", c.Session)
	h.Set("Accept", "application/json")
}

// LoomyPoints 积分档案。
type LoomyPoints struct {
	Permanent  float64 // 永久积分
	Daily      float64 // 每日赠送剩余
	DailyLimit float64
	DailyUsed  float64
	Total      float64
	Remaining  float64
	Used       float64
}

// FetchPoints GET /api/v1/points/records?pageNo=1&pageSize=1&recordType=all（balance 挂 records 响应上）。
func (c *LoomyClient) FetchPoints(ctx context.Context) (*LoomyPoints, error) {
	pts, err := c.fetchPointsOnce(ctx)
	if err != nil {
		// 100002：先 first-login 初始化再重试一次
		if strings.Contains(err.Error(), "100002") {
			_ = c.FirstLogin(ctx)
			pts, err = c.fetchPointsOnce(ctx)
		}
	}
	return pts, err
}

func (c *LoomyClient) fetchPointsOnce(ctx context.Context) (*LoomyPoints, error) {
	m, err := getJSON(ctx, loomyPointsBase+"/api/v1/points/records?pageNo=1&pageSize=1&recordType=all",
		c.loomyPointsHeaders)
	if err != nil {
		return nil, err
	}
	// 信封：data 或根
	d := mget(m, "data")
	if d == nil {
		d = m
	}
	// 业务码检查（信封里 code）
	if code := sstr(m["code"]); code == "100002" || code == "020002" {
		return nil, errors.New("Loomy 积分档案未初始化（code " + code + "）")
	}
	p := &LoomyPoints{
		Permanent: firstPos(fnum(d["balance"]), fnum(d["permanentPoints"]), fnum(d["currentBalance"]), fnum(d["longTermPoints"])),
		Daily:     firstPos(fnum(d["dailyBalance"]), fnum(d["dailyPoints"]), fnum(d["dailyGiftPoints"])),
	}
	if v, ok := d["dailyLimitPoints"]; ok {
		p.DailyLimit = fnum(v)
	} else if p.Permanent > 0 || p.Daily > 0 {
		p.DailyLimit = 5000 // 缺省口径（源码同款）
	}
	if v, ok := d["dailyConsumedPoints"]; ok {
		p.DailyUsed = fnum(v)
	} else {
		p.DailyUsed = p.DailyLimit - p.Daily
		if p.DailyUsed < 0 {
			p.DailyUsed = 0
		}
	}
	if p.Permanent == 0 && p.Daily == 0 {
		return nil, errors.New("Loomy 积分解析失败（会话可能已失效）")
	}
	p.Total = p.Permanent + p.DailyLimit
	p.Remaining = p.Permanent + p.Daily
	p.Used = p.DailyUsed
	return p, nil
}

// PointsQuota 转额度视图。
func (p *LoomyPoints) PointsQuota() *Quota {
	q := &Quota{Unit: "积分", Total: p.Total, Remaining: p.Remaining, Used: p.Used}
	q.Parts = append(q.Parts,
		Part{Name: "永久积分", Total: p.Permanent, Remaining: p.Permanent, Recurring: false},
		Part{Name: "每日赠送积分", Total: p.DailyLimit, Used: p.DailyUsed, Remaining: p.Daily, Recurring: true})
	return q
}

// FirstLogin POST /api/v1/points/first-login（幂等初始化）。
func (c *LoomyClient) FirstLogin(ctx context.Context) error {
	_, err := postJSON(ctx, loomyPointsBase+"/api/v1/points/first-login", func(h http.Header) {
		c.loomyPointsHeaders(h)
		h.Set("Content-Type", "application/json")
	}, map[string]any{})
	return err
}

// ─── 短信直登（CreditDaddy loomyAuth 移植） ───

// LoomySendCode 发送验证码（返回 msgid）。
func LoomySendCode(ctx context.Context, phone string) (string, error) {
	m, err := loomyAuthPost(ctx, "/login/phone/sendMsgCode",
		map[string]any{"ccode": "86", "phone": phone, "expire": 300})
	if err != nil {
		return "", err
	}
	d, err := loomyEnvelope(m)
	if err != nil {
		return "", err
	}
	msgid := sstr(d["msgid"])
	if msgid == "" {
		return "", errors.New("sendMsgCode 未返回 msgid")
	}
	return msgid, nil
}

// LoomySmsLogin 验证码换 session。
func LoomySmsLogin(ctx context.Context, phone, code, msgid string) (session, userID, phoneMasked string, err error) {
	m, err := loomyAuthPost(ctx, "/login/phone/checkCode",
		map[string]any{"ccode": "86", "phone": phone, "mcode": code, "msgid": msgid, "expire": 1209600})
	if err != nil {
		return "", "", "", err
	}
	d, err := loomyEnvelope(m)
	if err != nil {
		return "", "", "", err
	}
	session = sstr(d["session"])
	userID = firstNonEmpty(sstr(d["userid"]), sstr(d["uid"]))
	if session == "" {
		return "", "", "", errors.New("checkCode 未返回 session")
	}
	return session, userID, phone, nil
}

// LoomyRegister 新手机号注册（登录失败时同码注册再登）。
func LoomyRegister(ctx context.Context, phone, code string) error {
	_, err := loomyAuthPost(ctx, "/register/phone/submit", map[string]any{"phone": phone, "code": code})
	return err
}

// ─── 本地凭据（C:\Users\Public\Loomy\<UserHash>\userData\auth-session.json，明文） ───

// ScanLocalLoomy 读本机 Loomy 客户端会话。
func ScanLocalLoomy(username string) (session, userID, phone string, err error) {
	path := loomyLocalPath(username)
	data, rerr := readFileSafe(path)
	if rerr != nil {
		return "", "", "", fmt.Errorf("未找到 Loomy 本机会话（%s）", path)
	}
	var m map[string]any
	if json.Unmarshal(data, &m) != nil {
		return "", "", "", errors.New("auth-session.json 解析失败")
	}
	session = sstr(m["session"])
	userID = sstr(m["userid"])
	phone = sstr(m["phone"])
	if session == "" {
		return "", "", "", errors.New("auth-session.json 无 session")
	}
	return session, userID, phone, nil
}

// LocalPath 供日志展示（脱敏路径）。
func LocalPath(username string) string { return loomyLocalPath(username) }
