// Package webline — Cookie/Token 会话线客户端合集
// （mirasim / catpaw / modelscope / longcat / xiaomi-mimo / river / loomy / tokenharbor）。
//
// 全部为只读客户端：额度查询 + 身份验证；token 刷新只在 mirasim 与 river 提供。
// 凭据纪律：token/cookie 只在本机进程内流转；日志与报告全程脱敏。
package webline

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const fetchTimeout = 15 * time.Second

const browserUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36"

// APIError 带 HTTP 状态码的错误。
type APIError struct {
	Status int
	Msg    string
}

func (e *APIError) Error() string { return e.Msg }

// AuthDead 401/403 或明确会话失效。
func AuthDead(err error) bool {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.Status == 401 || ae.Status == 403
	}
	return strings.Contains(err.Error(), "会话已失效") || strings.Contains(err.Error(), "鉴权失败") ||
		strings.Contains(err.Error(), "登录失效") || strings.Contains(err.Error(), "未登录")
}

// Part 额度部件。
type Part struct {
	Name      string  `json:"name"`
	Total     float64 `json:"total"`
	Used      float64 `json:"used"`
	Remaining float64 `json:"remaining"`
	ExpiresAt string  `json:"expires_at,omitempty"`
	Recurring bool    `json:"recurring"`
}

// Quota 额度聚合。
type Quota struct {
	Total     float64
	Used      float64
	Remaining float64
	Unit      string // 空 = 数量；% = 百分比
	Plan      string
	PlanExpAt string
	Parts     []Part
}

// ─── 公共 HTTP ───

func doHTTP(ctx context.Context, method, url string, headers func(http.Header), body []byte) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return nil, err
	}
	if headers != nil {
		headers(req.Header)
	}
	client := &http.Client{Timeout: fetchTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return data, &APIError{Status: resp.StatusCode, Msg: fmt.Sprintf("鉴权失败（HTTP %d），会话可能已失效", resp.StatusCode)}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet := string(data)
		if len(snippet) > 140 {
			snippet = snippet[:140]
		}
		return data, &APIError{Status: resp.StatusCode, Msg: fmt.Sprintf("HTTP %d：%s", resp.StatusCode, snippet)}
	}
	return data, nil
}

func getJSON(ctx context.Context, url string, headers func(http.Header)) (map[string]any, error) {
	data, err := doHTTP(ctx, http.MethodGet, url, headers, nil)
	if err != nil {
		return nil, err
	}
	return parseObj(data)
}

func postJSON(ctx context.Context, url string, headers func(http.Header), body any) (map[string]any, error) {
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	data, err := doHTTP(ctx, http.MethodPost, url, headers, raw)
	if err != nil {
		return nil, err
	}
	return parseObj(data)
}

func parseObj(data []byte) (map[string]any, error) {
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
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
	}
	return 0
}

func fnum2(v any) float64 {
	f := fnum(v)
	return float64(int64(f*100+0.5)) / 100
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

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// secToISO 秒 epoch → ISO（<1e12 视为秒，否则毫秒）。
func secToISO(v float64) string {
	if v <= 0 {
		return ""
	}
	if v > 1e12 {
		v = v / 1000
	}
	if v > 253402300799 {
		return ""
	}
	return time.Unix(int64(v), 0).UTC().Format(time.RFC3339)
}
