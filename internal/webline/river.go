package webline

// ─── River AI（console.river.ai，WorkOS AuthKit 会话线） ───
//
// 余额三通道：cookie 直连（不带 Bearer）→ Bearer access_token → 刷新兑换后双发。
// WorkOS refresh_token 单次轮换：拿到新链必须立即落盘。

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
)

const riverConsole = "https://console.river.ai"
const riverAuthBase = "https://auth.console.river.ai"

// RiverSession 会话凭据。
type RiverSession struct {
	AccessToken  string
	RefreshToken string
	Cookie       string // 完整 cookie 串（WORKOS_REFRESH_SESSION 关键）
	ClientID     string
	AuthBase     string
	ExpiresAt    string
}

// RiverUser 用户身份。
type RiverUser struct {
	ID    string
	Email string
	Name  string
}

// RiverClient 客户端。
type RiverClient struct {
	Session RiverSession
}

func riverHeaders(h http.Header) {
	h.Set("Accept", "application/json, text/plain, */*")
	h.Set("Referer", riverConsole+"/billing")
	h.Set("User-Agent", browserUA)
}

// FetchConfig GET /api/auth/config → workos_client_id。
func (c *RiverClient) FetchConfig(ctx context.Context) (clientID, authBase string, err error) {
	m, err := getJSON(ctx, riverConsole+"/api/auth/config", riverHeaders)
	if err != nil {
		return "", "", err
	}
	clientID = sstr(m["workos_client_id"])
	authBase = riverAuthBase
	if hb := sstr(m["workos_api_hostname"]); hb != "" {
		if !strings.HasPrefix(hb, "http") {
			hb = "https://" + hb
		}
		authBase = hb
	}
	return clientID, authBase, nil
}

// parseRiverBalance 宽容解析：balance_usd 优先。
func parseRiverBalance(m map[string]any) (float64, error) {
	d := container(m)
	val := firstPos(
		fnum(d["balance_usd"]), fnum(d["balanceUsd"]), fnum(d["balance"]),
		fnum(d["available_balance_usd"]), fnum(d["availableBalance"]), fnum(m["balance_usd"]))
	if val <= 0 && d["balance"] == nil && d["balance_usd"] == nil {
		return 0, errors.New("余额字段解析失败")
	}
	return fnum2(val), nil
}

// FetchBalance 余额查询（三通道顺序固定）。
func (c *RiverClient) FetchBalance(ctx context.Context) (balance float64, usedChannel string, newSession *RiverSession, err error) {
	s := c.Session
	// 通道 0：cookie 直连（不发 Bearer）
	if s.Cookie != "" {
		m, e := getJSON(ctx, riverConsole+"/api/billing/account", func(h http.Header) {
			riverHeaders(h)
			h.Set("Cookie", s.Cookie)
		})
		if e == nil {
			if b, perr := parseRiverBalance(m); perr == nil {
				return b, "cookie", nil, nil
			}
		}
	}
	// 通道 1：Bearer accessToken
	if s.AccessToken != "" {
		m, e := getJSON(ctx, riverConsole+"/api/billing/account", func(h http.Header) {
			riverHeaders(h)
			h.Set("Authorization", "Bearer "+s.AccessToken)
			if s.Cookie != "" {
				h.Set("Cookie", s.Cookie)
			}
		})
		if e == nil {
			if b, perr := parseRiverBalance(m); perr == nil {
				return b, "bearer", nil, nil
			}
		}
	}
	// 通道 2：刷新兑换
	if s.RefreshToken == "" && s.Cookie == "" {
		return 0, "", nil, errors.New("无 refresh_token 且无会话 cookie，必须重新登录")
	}
	ns, rerr := c.Refresh(ctx)
	if rerr != nil {
		return 0, "", nil, rerr
	}
	m, e := getJSON(ctx, riverConsole+"/api/billing/account", func(h http.Header) {
		riverHeaders(h)
		h.Set("Authorization", "Bearer "+ns.AccessToken)
		if ns.Cookie != "" {
			h.Set("Cookie", ns.Cookie)
		}
	})
	if e != nil {
		return 0, "", nil, e
	}
	b, perr := parseRiverBalance(m)
	if perr != nil {
		return 0, "", nil, perr
	}
	return b, "refresh", ns, nil
}

// RiverRefreshResult 刷新结果。
type RiverRefreshResult struct {
	Session *RiverSession
	User    *RiverUser
}

// Refresh POST authenticate（grant_type=refresh_token；cookie 授予省略 refresh_token 字段）。
func (c *RiverClient) Refresh(ctx context.Context) (*RiverSession, error) {
	s := c.Session
	if s.RefreshToken == "" && s.Cookie == "" {
		return nil, errors.New("刷新前置条件不足（无 refresh_token 且无 cookie）")
	}
	clientID := s.ClientID
	authBase := s.AuthBase
	if clientID == "" || authBase == "" {
		cid, ab, err := c.FetchConfig(ctx)
		if err != nil {
			cid = ""
			ab = riverAuthBase
		}
		if clientID == "" {
			clientID = cid
		}
		if authBase == "" {
			authBase = ab
		}
	}
	body := map[string]any{
		"client_id":  clientID,
		"grant_type": "refresh_token",
	}
	if s.RefreshToken != "" {
		body["refresh_token"] = s.RefreshToken
	}
	req := func(h http.Header) {
		h.Set("Content-Type", "application/json")
		h.Set("Accept", "application/json")
		h.Set("User-Agent", browserUA)
		if s.Cookie != "" {
			h.Set("Cookie", s.Cookie)
		}
	}
	m, err := postJSON(ctx, authBase+"/user_management/authenticate", req, body)
	if err != nil {
		if AuthDead(err) {
			return nil, errors.New("WorkOS 会话已失效（refresh 链已死/已注销），请重新登录")
		}
		return nil, err
	}
	at := sstr(m["access_token"])
	if at == "" {
		return nil, errors.New("authenticate 未返回 access_token")
	}
	ns := &RiverSession{
		AccessToken:  at,
		RefreshToken: s.RefreshToken,
		Cookie:       s.Cookie,
		ClientID:     clientID,
		AuthBase:     authBase,
	}
	if rt := sstr(m["refresh_token"]); rt != "" {
		ns.RefreshToken = rt
	}
	if in := fnum(m["expires_in"]); in > 0 {
		ns.ExpiresAt = time.Now().Add(time.Duration(in) * time.Second).UTC().Format(time.RFC3339)
	}
	return ns, nil
}
