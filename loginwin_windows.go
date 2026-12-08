//go:build windows

package main

// ─── 内嵌登录窗口（独立线程 WebView2；页内定时读 localStorage/cookie 回传） ───
//
// 与 LevelDB 轮询的本质区别：Chrome 运行中 localStorage 常驻内存不落盘，文件轮询
// 几乎必然超时；本方案在页面里 setInterval 直读，登录成功秒级捕获。

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	webview "github.com/jchv/go-webview2"

	"clawdaddy/internal/core"
)

type winLoginLauncher struct {
	mu      sync.Mutex
	lw      webview.WebView
	current string // provider
}

// loginProfileDir 登录窗口专用 WebView2 数据目录（独立于主窗口，登录态可复用）。
func loginProfileDir() string {
	return filepath.Join(os.Getenv("AppData"), "ClawDaddy", "login-profile")
}

// captureScript 页面注入脚本：顶部横幅 + 定时捕获。
// __HINT__ / __NEED_COOKIE__ / __FORCE_FRESH__ 由 Go 端替换。
const captureScript = `(function(){
  if (window.__clawdaddyInjected) return; window.__clawdaddyInjected = true;
  window.__clawNeedCookie = __NEED_COOKIE__;
  if (__FORCE_FRESH__) {
    try {
      localStorage.removeItem('autoglm/token');
      localStorage.removeItem('autoglm/refreshToken');
    } catch(e) {}
  }
  function addBanner(){
    try {
      var host = document.body || document.documentElement;
      if (!host) { setTimeout(addBanner, 250); return; }
      var b = document.createElement('div');
      b.style.cssText = 'position:fixed;top:0;left:0;right:0;z-index:2147483647;background:linear-gradient(90deg,#f59e0b,#f97316);color:#111;font:13px/1.6 system-ui,Segoe UI;padding:9px 14px;text-align:center;box-shadow:0 2px 8px rgba(0,0,0,.25)';
      b.textContent = __HINT_JSON__;
      host.appendChild(b);
    } catch(e) { setTimeout(addBanner, 250); }
  }
  addBanner();
  var lastSent = '';
  setInterval(function(){
    try {
      var t = '', r = '', d = '', ck = '';
      try { t = localStorage.getItem('autoglm/token') || ''; } catch(e) {}
      try { r = localStorage.getItem('autoglm/refreshToken') || ''; } catch(e) {}
      try { d = localStorage.getItem('autoglm/deviceId') || ''; } catch(e) {}
      if (window.__clawNeedCookie) { try { ck = document.cookie || ''; } catch(e) {} }
      var payload = JSON.stringify({token:t, refresh_token:r, device_id:d, cookie:ck, href:location.href});
      if ((t || ck) && payload !== lastSent) {
        lastSent = payload;
        if (window.login_capture) { window.login_capture(payload).catch(function(){}); }
      }
    } catch(e) {}
  }, 1500);
})()`

func buildCaptureScript(spec core.EmbeddedLoginSpec, forceFresh bool) string {
	needCookie := "false"
	hintJSON := "\"" + strings.ReplaceAll(spec.Hint, "\"", "\\\"") + "\""
	switch spec.Provider {
	case "doubao":
		needCookie = "true"
	}
	s := strings.ReplaceAll(captureScript, "__HINT_JSON__", hintJSON)
	s = strings.ReplaceAll(s, "__NEED_COOKIE__", needCookie)
	s = strings.ReplaceAll(s, "__FORCE_FRESH__", boolJS(forceFresh))
	return s
}

func boolJS(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

// Launch 打开登录窗口（异步；内部线程运行自己的消息循环）。
func (l *winLoginLauncher) Launch(spec core.EmbeddedLoginSpec, forceFresh bool, onEvent func(stage, msg string), onCapture func(core.EmbeddedLoginCapture) bool) {
	l.mu.Lock()
	if l.lw != nil {
		l.mu.Unlock()
		onEvent("error", "登录窗口已打开，请先完成或取消当前登录")
		return
	}
	l.mu.Unlock()

	done := make(chan struct{})
	var once sync.Once
	finish := func() { once.Do(func() { close(done) }) }

	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		lw := webview.NewWithOptions(webview.WebViewOptions{
			DataPath: loginProfileDir(),
			WindowOptions: webview.WindowOptions{
				Title: spec.Title, Width: 1080, Height: 800, Center: true,
			},
		})
		if lw == nil {
			onEvent("error", "登录窗口创建失败（WebView2 运行时异常）")
			return
		}
		l.mu.Lock()
		l.lw = lw
		l.current = spec.Provider
		l.mu.Unlock()

		failed := map[string]bool{} // 已验证失败的 token：去重，避免每 1.5s 重复打网络
		var lastKey string
		var cbMu sync.Mutex
		_ = lw.Bind("login_capture", func(raw string) (bool, error) {
			var cap core.EmbeddedLoginCapture
			if err := json.Unmarshal([]byte(raw), &cap); err != nil {
				return false, err
			}
			if cap.Token == "" && cap.Cookie == "" {
				return false, nil
			}
			key := cap.Token + "|" + cap.RefreshToken + "|" + cap.Cookie
			cbMu.Lock()
			if key == lastKey || (cap.Token != "" && failed[cap.Token]) {
				cbMu.Unlock()
				return false, nil
			}
			lastKey = key
			cbMu.Unlock()
			// 验证在后台线程做（网络 30s 级），绝不冻结登录窗口的消息循环
			go func() {
				ok := onCapture(cap)
				if ok {
					finish()
					l.closeWindow()
				} else if cap.Token != "" {
					cbMu.Lock()
					failed[cap.Token] = true
					lastKey = ""
					cbMu.Unlock()
				}
			}()
			return false, nil
		})
		lw.Init(buildCaptureScript(spec, forceFresh))
		lw.Navigate(spec.URL)
		lw.Run()
		// 窗口已关闭（用户手动或捕获成功）
		l.mu.Lock()
		l.lw = nil
		l.current = ""
		l.mu.Unlock()
		finish()
	}()

	go func() {
		select {
		case <-done:
		case <-time.After(6 * time.Minute):
			onEvent("timeout", "等待登录超时（6 分钟内未捕获到有效登录态）；请重试或改用系统浏览器监控")
			l.closeWindow()
		}
	}()
}

func (l *winLoginLauncher) closeWindow() {
	l.mu.Lock()
	w := l.lw
	l.mu.Unlock()
	if w != nil {
		w.Destroy() // PostMessageW(WM_CLOSE)：线程安全
	}
}

// Cancel 关闭当前登录窗口。
func (l *winLoginLauncher) Cancel() {
	l.mu.Lock()
	p := l.current
	l.mu.Unlock()
	if p != "" {
		fmt.Fprintln(os.Stderr, "login window canceled")
	}
	l.closeWindow()
}
