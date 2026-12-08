package core

// ─── 内嵌登录窗口（WebView2 独立窗口 + 页内定时读取 localStorage） ───
//
// 为什么替换 LevelDB 轮询为主路径：Chrome/Edge 运行期间 localStorage 写在内存，
// LevelDB 文件要等 flush/关浏览器才落盘 —— 用户登录完等满 4 分钟也扫不到。
// 内嵌窗口直接在页面里 setInterval 读 localStorage 并经绑定回传，登录成功秒级捕获。
//
// 线程模型（go-webview2 语义）：
//   - 登录窗口在独立 OS 线程创建并自泵消息循环；关闭只退出该线程，不影响主窗。
//   - DataPath 独立目录（复用登录态，二次登录免重输）。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"clawdaddy/internal/api"
	"clawdaddy/internal/store"
)

// sha256Hex 十六进制小写 SHA256。
func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// newUUIDStr 新 UUID（api.NewUUID 的本地别名）。
func newUUIDStr() string { return api.NewUUID() }

// EmbeddedLoginSpec 登录窗口参数。
type EmbeddedLoginSpec struct {
	Provider string // autoclaw / doubao
	Title    string
	URL      string
	Hint     string // 窗口内横幅提示（页面顶部注入）
}

// EmbeddedLoginCapture 捕获到的登录态（凭据只在本机进程内流转）。
type EmbeddedLoginCapture struct {
	Token        string `json:"token,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	DeviceID     string `json:"device_id,omitempty"`
	Cookie       string `json:"cookie,omitempty"`
	Href         string `json:"href,omitempty"`
}

// EmbeddedLoginLauncher 由 main（WebView2 侧）实现。
// Launch 必须异步返回（窗口在内部线程运行）；onCapture 返回 true 表示验证入库成功，
// 实现方应当关闭窗口；onEvent 推送 stage: started/captured/timeout/error。
type EmbeddedLoginLauncher interface {
	Launch(spec EmbeddedLoginSpec, forceFresh bool, onEvent func(stage, msg string), onCapture func(EmbeddedLoginCapture) bool)
	Cancel()
}

// elMu 串行化内嵌登录会话。
var elMu sync.Mutex

var errLoginBusy = errors.New("已有登录会话在进行中，请先完成或取消")

// SupportedEmbedLogin 该产品线是否支持内嵌登录窗口。
func SupportedEmbedLogin(provider string) bool {
	switch provider {
	case store.ProviderAutoClaw:
		return true
	}
	return false
}

// EmbedLoginSpec 产品线 → 登录窗口参数。
func EmbedLoginSpec(provider string) (EmbeddedLoginSpec, error) {
	switch provider {
	case store.ProviderAutoClaw:
		// autoglm.zhipuai.cn 是 SPA：未登录时站内自动出现登录界面；
		// 登录完成后 token 写入 localStorage（autoglm/token / autoglm/refreshToken）。
		return EmbeddedLoginSpec{
			Provider: provider,
			Title:    "登录 AutoClaw — 登录成功后自动返回",
			URL:      "https://autoglm.zhipuai.cn/",
			Hint:     "正在等待 AutoClaw 登录：请在本窗口完成登录（手机验证码或扫码）。登录成功后本窗口会自动关闭并回到 ClawDaddy。",
		}, nil
	}
	return EmbeddedLoginSpec{}, fmt.Errorf("该产品线不支持内嵌登录窗口")
}

// StartEmbeddedLogin 启动内嵌登录（异步；事件经 Emit("browserlogin",…) 推送 UI）。
func (s *Service) StartEmbeddedLogin(provider string) error {
	elMu.Lock()
	defer elMu.Unlock()
	if s.LoginLauncher == nil {
		return errors.New("内嵌登录窗口组件未就绪")
	}
	if embedRunning() {
		return errLoginBusy
	}
	spec, err := EmbedLoginSpec(provider)
	if err != nil {
		return err
	}
	embedMarkRunning(true)
	s.emitLoginEvent("started", "已打开登录窗口（"+spec.Title+"），请在窗口内完成登录", "")
	go func() {
		defer embedMarkRunning(false)
		launchAt := time.Now()
		s.LoginLauncher.Launch(spec, true,
			func(stage, msg string) {
				s.emitLoginEvent(stage, msg, "")
			},
			func(cap EmbeddedLoginCapture) bool {
				if time.Since(launchAt) < 800*time.Millisecond {
					return false // 页面自身残留登录态的瞬时值：稍等用户确认
				}
				name, err := s.verifyEmbedCapture(provider, cap)
				if err != nil {
					s.Log("warn", "LOGIN", "捕获到登录态但校验未通过，继续等待："+err.Error())
					return false
				}
				s.emitLoginEvent("captured", "已捕获登录态并验证入库", name)
				s.Submit(func() { _ = s.RefreshAccountLatest(name) })
				return true
			})
	}()
	return nil
}

// RefreshAccountLatest 按名字找账号刷新一次余额（登录成功后的首屏数据）。
func (s *Service) RefreshAccountLatest(name string) error {
	if name == "" {
		return nil
	}
	for _, a := range s.Store.GetAccounts() {
		if a.Name == name {
			return s.RefreshAccount(a.ID)
		}
	}
	return nil
}

func (s *Service) emitLoginEvent(stage, msg, name string) {
	s.Emit("browserlogin", map[string]any{"stage": stage, "message": msg, "name": name, "mode": "window"})
	s.Log("info", "LOGIN", stage+": "+msg)
}

// verifyEmbedCapture 按产品线验证捕获值并入库。
func (s *Service) verifyEmbedCapture(provider string, cap EmbeddedLoginCapture) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	switch provider {
	case store.ProviderAutoClaw:
		return s.VerifyAndStore(ctx, cap.Token, cap.RefreshToken, cap.DeviceID, "browser")
	}
	return "", fmt.Errorf("不支持的产品线：%s", provider)
}

// CancelEmbeddedLogin 取消内嵌登录（关窗口）。
func (s *Service) CancelEmbeddedLogin() {
	elMu.Lock()
	defer elMu.Unlock()
	if s.LoginLauncher != nil {
		s.LoginLauncher.Cancel()
	}
}

// ─── 会话状态（跨 core/launcher 的一致性标记） ───

var embedState struct {
	mu     sync.Mutex
	window bool
}

func embedMarkRunning(v bool) {
	embedState.mu.Lock()
	embedState.window = v
	embedState.mu.Unlock()
}

func embedRunning() bool {
	embedState.mu.Lock()
	defer embedState.mu.Unlock()
	return embedState.window
}
