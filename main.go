// ClawDaddy — AutoClaw 多账号额度管家（GUI 主程序）
//
// 形态：Go + WebView2 单文件 exe。业务逻辑全部在 internal/*，本文件只做：
//  1. WebView2 窗口与运行时检测
//  2. JS ↔ Go 桥（同步 Bind + 异步 emit）
//  3. 日志落盘 + 服务/调度器生命周期
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	webview "github.com/jchv/go-webview2"
	"github.com/jchv/go-webview2/webviewloader"

	"clawdaddy/internal/api"
	"clawdaddy/internal/core"
	"clawdaddy/internal/store"
	"clawdaddy/internal/workbuddy"
)

const Version = "1.0.0"

// BuildTag 构建标识（规范 §2.4：无 git revision 时用 dev-YYYYMMDD；与 Version 分离，
// 保证「版本号不乱迭代」的同时日志能区分构建）。窗口标题/关于页/日志/zip 名一致引用。
const BuildTag = "dev-20261208"

// ─── 全局 UI 引用 ───

var (
	uiMu   sync.Mutex
	wv     webview.WebView
	logBuf []string
	logSeq int64
	logMu  sync.Mutex
	logF   *os.File
)

// emitUI 向 UI 派发事件（线程安全）。
func emitUI(event string, payload any) {
	uiMu.Lock()
	w := wv
	uiMu.Unlock()
	if w == nil {
		return
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return
	}
	evJSON, _ := json.Marshal(event)
	w.Dispatch(func() {
		w.Eval("window.__emit && window.__emit(" + string(evJSON) + ", " + string(data) + ")")
	})
}

func logf(level, tag, msg string) {
	line := time.Now().Format("01-02 15:04:05") + " [" + strings.ToUpper(level) + "] " + tag + " " + msg
	logMu.Lock()
	logSeq++
	entry := map[string]any{"seq": logSeq, "time": time.Now().Format("15:04:05"), "level": level, "tag": tag, "msg": msg}
	logBuf = append(logBuf, "___JSON___"+mustJSON(entry))
	if len(logBuf) > 600 {
		logBuf = logBuf[len(logBuf)-600:]
	}
	if logF != nil {
		_, _ = logF.WriteString(line + "\n")
	}
	logMu.Unlock()
	emitUI("log", entry)
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return `{}`
	}
	return string(b)
}

// recentLogs 返回最近日志（解析缓存的 JSON 行）。
func recentLogs(since int64) []map[string]any {
	logMu.Lock()
	defer logMu.Unlock()
	var out []map[string]any
	for _, l := range logBuf {
		if strings.HasPrefix(l, "___JSON___") {
			var m map[string]any
			if json.Unmarshal([]byte(l[len("___JSON___"):]), &m) == nil {
				if v, ok := m["seq"].(float64); ok && int64(v) > since {
					out = append(out, m)
				}
			}
		}
	}
	return out
}

// ─── 异步桥 ───

type bridgeReq struct {
	Req     string          `json:"req"`
	Payload json.RawMessage `json:"payload"`
}

// bindAsync 异步桥：JS 侧 call(name, payload) → Promise；完成时 emit("async:"+name,{req,ok,data,error})。
// 所有网络类操作必须走这里（不能阻塞 WebView 消息线程）。
func bindAsync(w webview.WebView, name string, fn func(payload json.RawMessage) (any, error)) {
	_ = w.Bind(name, func(raw string) (map[string]any, error) {
		var req bridgeReq
		if err := json.Unmarshal([]byte(raw), &req); err != nil {
			return nil, fmt.Errorf("桥参数解析失败：%v", err)
		}
		go func() {
			data, err := fn(req.Payload)
			resp := map[string]any{"req": req.Req}
			if err != nil {
				resp["ok"] = false
				resp["error"] = err.Error()
			} else {
				resp["ok"] = true
				resp["data"] = data
			}
			emitUI("async:"+name, resp)
		}()
		return map[string]any{"queued": true}, nil
	})
}

func decodeArg[T any](payload json.RawMessage) (T, error) {
	var v T
	if len(payload) == 0 {
		return v, nil
	}
	err := json.Unmarshal(payload, &v)
	return v, err
}

// ─── main ───

func main() {
	// 1. WebView2 运行时预检（缺失时弹原生提示而不是白屏）
	if ver, err := webviewloader.GetInstalledVersion(); err != nil || ver == "" {
		messageBox("缺少 WebView2 运行时",
			"ClawDaddy 需要 Microsoft Edge WebView2 运行时。\n\nWindows 11 一般自带；如果没有，请下载安装：\nhttps://developer.microsoft.com/microsoft-edge/webview2/\n\n（装好后重新打开本程序即可）")
		return
	}

	// 2. 存储 + 服务
	box, err := store.NewSecretBox()
	if err != nil {
		messageBox("初始化失败", "加密组件初始化失败："+err.Error())
		return
	}
	st, err := store.Open(box)
	if err != nil {
		messageBox("初始化失败", "本地数据打开失败："+err.Error()+"\n目录："+store.DataDir())
		return
	}
	if err := openLogFile(); err != nil {
		fmt.Fprintln(os.Stderr, "日志文件打开失败:", err)
	}
	logf("info", "APP", "ClawDaddy v"+Version+"（build "+BuildTag+"，多产品线额度管家）启动，数据目录："+store.DataDir())

	svc := core.New(st, logf, emitUI)
	svc.LoginLauncher = &winLoginLauncher{}
	// 启动维护（先于调度器，避免补签轮空转）：
	//   1) §13：ZCode 产品线已移除 —— 账号库里的 zcode 账号先备份再移除（不碰 ~/.zcode/v2）
	//   2) BUG-I：凭据明确过期的启用账号统一停用（不再让自动签到在必然失败上重试）
	svc.MigrateRemovedProviders()
	svc.StartupSweep()
	sched := core.NewScheduler(svc)
	svc.OnResync = sched.Resync
	sched.Start()
	defer func() {
		svc.Close()
		sched.Stop()
		if logF != nil {
			_ = logF.Close()
		}
	}()

	// 3. 窗口
	w := webview.NewWithOptions(webview.WebViewOptions{
		Debug:         false,
		WindowOptions: webview.WindowOptions{Title: "ClawDaddy v" + Version + " (" + BuildTag + ") — 多产品线额度管家", Width: 1200, Height: 820, Center: true},
	})
	if w == nil {
		messageBox("启动失败", "WebView2 窗口创建失败。请更新 Edge WebView2 运行时后重试。")
		return
	}
	uiMu.Lock()
	wv = w
	uiMu.Unlock()
	defer w.Destroy()

	// 标题栏 / 任务栏图标（UI-01；资源由 build/winres.json 注入 exe）
	setWindowIcon(w.Window())

	registerBridge(w, svc)

	w.SetHtml(uiHTML)
	w.Run()

	uiMu.Lock()
	wv = nil
	uiMu.Unlock()
}

func openLogFile() error {
	p := store.Paths()["log"]
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	logF = f
	return nil
}

// ─── 桥注册 ───

func registerBridge(w webview.WebView, svc *core.Service) {
	// 同步：环境信息
	_ = w.Bind("ui_env", func() map[string]any {
		cfg := svc.Store.GetSettings()
		return map[string]any{
			"version":  Version,
			"buildTag": BuildTag,
			"dataDir":  store.DataDir(),
			"platform": runtimeGOOS(),
			"webBase":  cfg.OpenWebBase,
		}
	})

	// 同步：账号列表（快，本地读）
	_ = w.Bind("list_accounts", func() []core.AccountView { return svc.ListAccounts() })

	// 同步：设置
	_ = w.Bind("get_settings", func() map[string]any {
		cfg := svc.Store.GetSettings()
		return map[string]any{
			"settings": cfg,
			"nextRun":  schedNextISO(svc),
		}
	})

	// 同步：日志增量
	_ = w.Bind("get_logs", func(since int64) []map[string]any { return recentLogs(since) })
	bindAsync(w, "checkin", func(p json.RawMessage) (any, error) {
		in, _ := decodeArg[struct {
			ID    string `json:"id"`
			Force bool   `json:"force"`
		}](p)
		done := make(chan core.CheckinOutcome, 1)
		svc.Submit(func() { done <- svc.CheckinAccount(in.ID, in.Force) })
		out := <-done
		return out, nil
	})

	bindAsync(w, "checkin_all", func(p json.RawMessage) (any, error) {
		in, _ := decodeArg[struct {
			Force bool `json:"force"`
		}](p)
		done := make(chan []core.CheckinOutcome, 1)
		svc.Submit(func() { done <- svc.CheckinAll(in.Force, false) })
		return map[string]any{"results": <-done}, nil
	})

	bindAsync(w, "refresh_balance", func(p json.RawMessage) (any, error) {
		in, _ := decodeArg[struct {
			ID  string `json:"id"`
			All bool   `json:"all"`
		}](p)
		done := make(chan error, 1)
		if in.All {
			svc.Submit(func() { svc.RefreshAll(); done <- nil })
			<-done
			return map[string]any{"ok": true}, nil
		}
		svc.Submit(func() { done <- svc.RefreshAccount(in.ID) })
		if err := <-done; err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, nil
	})

	bindAsync(w, "claim_task", func(p json.RawMessage) (any, error) {
		in, _ := decodeArg[struct {
			ID   string `json:"id"`
			Code string `json:"code"`
		}](p)
		type resT = struct {
			Msg string
			Err error
		}
		done := make(chan resT, 1)
		svc.Submit(func() {
			msg, err := svc.TaskClaim(in.ID, in.Code)
			done <- resT{msg, err}
		})
		r := <-done
		if r.Err != nil {
			return nil, r.Err
		}
		return map[string]any{"message": r.Msg}, nil
	})

	bindAsync(w, "get_ledgers", func(p json.RawMessage) (any, error) {
		in, _ := decodeArg[struct {
			ID     string `json:"id"`
			Cursor string `json:"cursor"`
		}](p)
		type resT = struct {
			Page *api.LedgerPage
			Err  error
		}
		done := make(chan resT, 1)
		svc.Submit(func() {
			page, err := svc.Ledgers(in.ID, in.Cursor)
			done <- resT{page, err}
		})
		r := <-done
		if r.Err != nil {
			return nil, r.Err
		}
		return r.Page, nil
	})

	bindAsync(w, "open_web", func(p json.RawMessage) (any, error) {
		in, _ := decodeArg[struct {
			ID string `json:"id"`
		}](p)
		type resT = struct {
			URL string
			Err error
		}
		done := make(chan resT, 1)
		svc.Submit(func() {
			u, err := svc.WebLoginURL(in.ID)
			done <- resT{u, err}
		})
		r := <-done
		if r.Err != nil {
			return nil, r.Err
		}
		if err := openBrowserCmd(r.URL); err != nil {
			return nil, err
		}
		logf("info", "WEB", "已在浏览器打开网页版（自动写入该账号登录态）")
		return map[string]any{"url": r.URL}, nil
	})

	// 本机导入：先扫描预览（不入库不验证），用户勾选后 import_candidates 只导所选。
	// 这是用户实测要求的交互：选目录/文件 → 只匹配该位置 → 勾选 → 导入。
	bindAsync(w, "scan_local_all", func(p json.RawMessage) (any, error) {
		done := make(chan *core.ScanPreview, 1)
		svc.Submit(func() { done <- svc.ScanLocalAll() })
		return <-done, nil
	})
	bindAsync(w, "scan_local_dir", func(p json.RawMessage) (any, error) {
		in, _ := decodeArg[struct {
			Dir string `json:"dir"`
		}](p)
		if strings.TrimSpace(in.Dir) == "" {
			return nil, fmt.Errorf("目录为空")
		}
		done := make(chan *core.ScanPreview, 1)
		svc.Submit(func() {
			res, err := svc.ScanLocalDir(in.Dir)
			if err != nil {
				done <- &core.ScanPreview{Notes: []string{err.Error()}}
			} else {
				done <- res
			}
		})
		return <-done, nil
	})
	bindAsync(w, "scan_local_file", func(p json.RawMessage) (any, error) {
		in, _ := decodeArg[struct {
			Path     string `json:"path"`
			Provider string `json:"provider"`
		}](p)
		if strings.TrimSpace(in.Path) == "" {
			return nil, fmt.Errorf("文件路径为空")
		}
		done := make(chan *core.ScanPreview, 1)
		svc.Submit(func() {
			res, err := svc.ScanLocalFile(in.Path, in.Provider)
			if err != nil {
				done <- &core.ScanPreview{Notes: []string{err.Error()}}
			} else {
				done <- res
			}
		})
		return <-done, nil
	})
	bindAsync(w, "import_candidates", func(p json.RawMessage) (any, error) {
		in, _ := decodeArg[struct {
			ScanID string `json:"scan_id"`
			IDs    []int  `json:"ids"`
		}](p)
		done := make(chan *core.ImportReport, 1)
		svc.Submit(func() { done <- svc.ImportCandidates(in.ScanID, in.IDs) })
		return <-done, nil
	})

	// 多产品线 token 粘贴添加（workbuddy / minimax / trae）
	bindAsync(w, "add_token_account", func(p json.RawMessage) (any, error) {
		in, err := decodeArg[struct {
			Provider     string `json:"provider"`
			Token        string `json:"token"`
			RefreshToken string `json:"refresh_token"`
			Name         string `json:"name"`
		}](p)
		if err != nil {
			return nil, err
		}
		type resT = struct {
			Acc *store.Account
			Err error
		}
		done := make(chan resT, 1)
		svc.Submit(func() {
			a, err := svc.AddTokenAccount(in.Provider, in.Token, in.RefreshToken, in.Name)
			done <- resT{a, err}
		})
		r := <-done
		if r.Err != nil {
			return nil, r.Err
		}
		return map[string]any{"account": r.Acc}, nil
	})

	// 豆包 cookie 粘贴添加
	// cookie 线粘贴添加（modelscope / longcat / xiaomi-mimo / tokenharbor）
	bindAsync(w, "add_cookie_account", func(p json.RawMessage) (any, error) {
		in, _ := decodeArg[struct {
			Provider string `json:"provider"`
			Cookie   string `json:"cookie"`
			Name     string `json:"name"`
		}](p)
		type resT = struct {
			Acc *store.Account
			Err error
		}
		done := make(chan resT, 1)
		svc.Submit(func() {
			a, err := svc.AddCookieAccount(in.Provider, in.Cookie, in.Name)
			done <- resT{a, err}
		})
		r := <-done
		if r.Err != nil {
			return nil, r.Err
		}
		return map[string]any{"account": r.Acc}, nil
	})

	// Qoder 设备码登录（浏览器 OAuth + 轮询）
	bindAsync(w, "qoder_login_start", func(p json.RawMessage) (any, error) {
		in, _ := decodeArg[struct {
			Region string `json:"region"`
		}](p)
		if err := svc.StartQoderDeviceLogin(in.Region); err != nil {
			return nil, err
		}
		return map[string]any{"started": true}, nil
	})
	_ = w.Bind("qoder_login_cancel", func() bool {
		svc.CancelQoderDeviceLogin()
		return true
	})

	bindAsync(w, "add_doubao", func(p json.RawMessage) (any, error) {
		in, _ := decodeArg[struct {
			Cookie string `json:"cookie"`
			Name   string `json:"name"`
		}](p)
		type resT = struct {
			Acc *store.Account
			Err error
		}
		done := make(chan resT, 1)
		svc.Submit(func() {
			a, err := svc.AddDoubaoAccount(in.Cookie, in.Name)
			done <- resT{a, err}
		})
		r := <-done
		if r.Err != nil {
			return nil, r.Err
		}
		return map[string]any{"account": r.Acc}, nil
	})

	// WorkBuddy：切换客户端登录
	bindAsync(w, "wb_switch", func(p json.RawMessage) (any, error) {
		in, _ := decodeArg[struct {
			ID string `json:"id"`
		}](p)
		type resT = struct {
			File string
			Err  error
		}
		done := make(chan resT, 1)
		svc.Submit(func() {
			f, err := svc.SwitchWbClient(in.ID)
			done <- resT{f, err}
		})
		r := <-done
		if r.Err != nil {
			return nil, r.Err
		}
		return map[string]any{"file": r.File}, nil
	})

	// WorkBuddy：官方插件浏览器登录（authUrl → 轮询 → 入库）
	bindAsync(w, "wb_login_start", func(p json.RawMessage) (any, error) {
		in, _ := decodeArg[struct {
			Provider string `json:"provider"`
		}](p)
		if in.Provider == "" {
			in.Provider = "workbuddy"
		}
		if err := svc.StartWbBrowserLogin(in.Provider); err != nil {
			return nil, err
		}
		return map[string]any{"started": true}, nil
	})
	_ = w.Bind("wb_login_cancel", func() bool {
		svc.CancelWbBrowserLogin()
		return true
	})

	// WorkBuddy：网页活动（额外补偿/首月赠礼）查询与领取
	bindAsync(w, "wb_activities", func(p json.RawMessage) (any, error) {
		in, _ := decodeArg[struct {
			ID string `json:"id"`
		}](p)
		type resT = struct {
			List []workbuddy.Activity
			Err  error
		}
		done := make(chan resT, 1)
		svc.Submit(func() {
			list, err := svc.WbActivities(in.ID)
			done <- resT{list, err}
		})
		r := <-done
		if r.Err != nil {
			return nil, r.Err
		}
		return map[string]any{"activities": r.List}, nil
	})
	bindAsync(w, "wb_claim", func(p json.RawMessage) (any, error) {
		in, _ := decodeArg[struct {
			ID   string `json:"id"`
			Kind string `json:"kind"`
		}](p)
		type resT = struct {
			Msg    string
			Amount int64
			Err    error
		}
		done := make(chan resT, 1)
		svc.Submit(func() {
			msg, amount, err := svc.WbClaimActivity(in.ID, in.Kind)
			done <- resT{msg, amount, err}
		})
		r := <-done
		if r.Err != nil {
			return nil, r.Err
		}
		return map[string]any{"message": r.Msg, "amount": r.Amount}, nil
	})

	// 原生对话框（同步，必须在消息线程）
	_ = w.Bind("pick_folder", func(title string) string { return pickFolder(title) })
	_ = w.Bind("pick_file", func(title, filter string) string { return pickFile(title, filter) })

	// 读取选中的文本文件（导入导出文件；限 4MB，只读）
	_ = w.Bind("read_text_file", func(path string) string {
		data, err := os.ReadFile(path)
		if err != nil || len(data) > 4<<20 {
			return ""
		}
		return string(data)
	})

	// ─── 内嵌登录窗口（主路径：独立 WebView2 窗口 + 页内直读 localStorage，秒级捕获） ───
	bindAsync(w, "login_start", func(p json.RawMessage) (any, error) {
		in, _ := decodeArg[struct {
			Provider string `json:"provider"`
		}](p)
		if in.Provider == "" {
			in.Provider = "autoclaw"
		}
		if err := svc.StartEmbeddedLogin(in.Provider); err != nil {
			return nil, err
		}
		return map[string]any{"started": true}, nil
	})
	_ = w.Bind("login_cancel", func() bool {
		svc.CancelEmbeddedLogin()
		return true
	})

	// ─── 系统浏览器登录监控（备用：LevelDB 落盘轮询；Chrome 运行中常扫不到，仅供兜底） ───
	bindAsync(w, "browser_login_start", func(p json.RawMessage) (any, error) {
		if err := svc.StartBrowserLogin(); err != nil {
			return nil, err
		}
		return map[string]any{"started": true}, nil
	})
	_ = w.Bind("browser_login_cancel", func() bool {
		svc.CancelBrowserLogin()
		return true
	})

	// ─── 邀请码 ───
	bindAsync(w, "invite_status", func(p json.RawMessage) (any, error) {
		in, _ := decodeArg[struct {
			ID string `json:"id"`
		}](p)
		type resT = struct {
			View *core.InviteView
			Err  error
		}
		done := make(chan resT, 1)
		svc.Submit(func() {
			v, err := svc.InviteStatus(in.ID)
			done <- resT{v, err}
		})
		r := <-done
		if r.Err != nil {
			return nil, r.Err
		}
		return r.View, nil
	})
	bindAsync(w, "invite_bind", func(p json.RawMessage) (any, error) {
		in, _ := decodeArg[struct {
			ID   string `json:"id"`
			Code string `json:"code"`
		}](p)
		type resT = struct {
			Msg string
			Err error
		}
		done := make(chan resT, 1)
		svc.Submit(func() {
			msg, err := svc.InviteBind(in.ID, in.Code)
			done <- resT{msg, err}
		})
		r := <-done
		if r.Err != nil {
			return nil, r.Err
		}
		return map[string]any{"message": r.Msg}, nil
	})

	// ─── 短信直登（国内版小号线） ───
	bindAsync(w, "sms_send", func(p json.RawMessage) (any, error) {
		in, _ := decodeArg[struct {
			Phone string `json:"phone"`
		}](p)
		type resT = struct {
			Dev string
			Err error
		}
		done := make(chan resT, 1)
		svc.Submit(func() {
			dev, err := svc.SmsSendCode(in.Phone)
			done <- resT{dev, err}
		})
		r := <-done
		if r.Err != nil {
			return nil, r.Err
		}
		return map[string]any{"sent": true}, nil
	})
	bindAsync(w, "sms_login", func(p json.RawMessage) (any, error) {
		in, _ := decodeArg[struct {
			Phone string `json:"phone"`
			Code  string `json:"code"`
		}](p)
		type resT = struct {
			Res *core.SmsLoginResult
			Err error
		}
		done := make(chan resT, 1)
		svc.Submit(func() {
			res, err := svc.SmsLogin(in.Phone, in.Code)
			done <- resT{res, err}
		})
		r := <-done
		if r.Err != nil {
			return nil, r.Err
		}
		return r.Res, nil
	})

	// ─── 导入导出（密码加密） ───
	bindAsync(w, "export_accounts", func(p json.RawMessage) (any, error) {
		in, _ := decodeArg[struct {
			Passphrase string `json:"passphrase"`
		}](p)
		type resT = struct {
			Text string
			Err  error
		}
		done := make(chan resT, 1)
		svc.Submit(func() {
			text, err := svc.ExportAccounts(in.Passphrase)
			done <- resT{text, err}
		})
		r := <-done
		if r.Err != nil {
			return nil, r.Err
		}
		return map[string]any{"text": r.Text}, nil
	})
	_ = w.Bind("save_text_file", func(dir, name, content string) (map[string]any, error) {
		dir = strings.TrimSpace(dir)
		name = strings.TrimSpace(name)
		if dir == "" || name == "" {
			return nil, fmt.Errorf("目录或文件名为空")
		}
		if len(content) > 16<<20 {
			return nil, fmt.Errorf("内容超过 16MB")
		}
		full := filepath.Join(dir, name)
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			return nil, err
		}
		logf("info", "EXPORT", "已写出备份文件："+full)
		return map[string]any{"path": full}, nil
	})

	bindAsync(w, "import_accounts", func(p json.RawMessage) (any, error) {
		in, _ := decodeArg[struct {
			Payload    string `json:"payload"`
			Passphrase string `json:"passphrase"`
		}](p)
		type resT = struct {
			N     int
			Names []string
			Err   error
		}
		done := make(chan resT, 1)
		svc.Submit(func() {
			n, names, err := svc.ImportAccounts(in.Payload, in.Passphrase)
			done <- resT{n, names, err}
		})
		r := <-done
		if r.Err != nil {
			return nil, r.Err
		}
		return map[string]any{"imported": r.N, "names": r.Names}, nil
	})

	bindAsync(w, "save_settings", func(p json.RawMessage) (any, error) {
		patch, err := decodeArg[core.SaveSettingsPatch](p)
		if err != nil {
			return nil, err
		}
		type resT = struct {
			Settings store.Settings
			Err      error
		}
		done := make(chan resT, 1)
		svc.Submit(func() {
			cfg, err := svc.SaveSettings(patch)
			done <- resT{cfg, err}
		})
		r := <-done
		if r.Err != nil {
			return nil, r.Err
		}
		return map[string]any{"settings": r.Settings, "nextRun": schedNextISO(svc)}, nil
	})

	// 同步：简单管理操作
	_ = w.Bind("delete_account", func(id string) bool { return svc.DeleteAccount(id) })
	_ = w.Bind("rename_account", func(id, name string) bool {
		if err := svc.RenameAccount(id, name); err != nil {
			return false
		}
		return true
	})
	_ = w.Bind("set_active", func(id string) bool {
		return svc.SetActive(id) == nil
	})
	_ = w.Bind("set_enabled", func(id string, enabled bool) bool {
		return svc.SetEnabled(id, enabled) == nil
	})
	_ = w.Bind("open_data_dir", func() bool {
		return openBrowserCmd(store.DataDir()) == nil
	})
}

func schedNext(svc *core.Service) time.Time {
	if svc.OnResync == nil {
		return time.Time{}
	}
	// 调度器的 NextRun 通过闭包注入：svc.OnResync 只是 Resync；这里用 state 里存的 NextTickAt
	state := svc.Store.GetState()
	if state.NextTickAt == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, state.NextTickAt)
	if err != nil {
		return time.Time{}
	}
	return t
}

func schedNextISO(svc *core.Service) string {
	t := schedNext(svc)
	if t.IsZero() {
		return ""
	}
	return t.Format("01-02 15:04")
}

func ctxWithTimeout() (ctxT, cancelT) { return contextWithTimeout(90 * time.Second) }
