# ClawDaddy

> Windows 桌面端的多产品线额度管家：一个窗口管理多个 AI 产品的账号、每日签到、额度查询与账号切换。

ClawDaddy 是一个 Go + WebView2 的单文件 GUI 程序。它面向自己的本机账号：读取你已登录的客户端凭据、按产品线查询额度、执行每日签到，并把所有数据保存在本机。

## 功能

- **多产品线统一管理**：AutoClaw、WorkBuddy（国内/国际）、MiniMax、Trae、Qoder（国内/国际）、豆包、妙手 CatPaw、讯飞 Loomy、Mirasim、ModelScope、LongCat、小米 MiMo、River、Token Harbor。
- **每日自动签到**：定时 + 随机抖动 + 失败退避；也支持单个账号、单个产品线手动签到。
- **额度与过期提醒**：钱包批次、即将过期积分、任务奖励、积分流水。
- **多账号切换**：网页版一键写入登录态、WorkBuddy 客户端冷切换。
- **本机登录态导入**：AutoClaw 桌面端凭据（DPAPI）、浏览器 localStorage、WorkBuddy / MiniMax / Trae / Qoder 等客户端。
- **浏览器登录捕获**：AutoClaw 网页版、WorkBuddy 官方插件授权、Qoder 设备码、MiniMax 设备码。
- **本机加密存储**：token 使用 Windows DPAPI 加密；支持带密码的加密导入/导出备份。
- **深色 GUI，单文件 exe**，支持开机自启（可选）。

## 截图

| 总览 | 账号管理 |
|---|---|
| ![总览](docs/screenshots/overview.png) | ![账号管理](docs/screenshots/accounts.png) |

### 添加账号

![添加账号](docs/screenshots/add-account.png)

> 截图使用演示数据（账号名与手机号均为占位），不包含真实账号信息。

## 快速开始

1. 运行 `ClawDaddy.exe`（Windows 10/11，需要系统自带的 Edge WebView2）。
2. 点「添加账号」，选一种方式：
   - **浏览器登录**：按提示在弹出的浏览器里完成登录，程序自动捕获登录态；
   - **本机扫描**：读取本机已登录客户端的凭据；
   - **粘贴 token**；
   - **短信直登**（AutoClaw 国内版）。
3. 在账号卡片上点「刷新额度」「签到领取」，或者在设置里打开每日自动签到。

数据目录：`%APPDATA%\ClawDaddy\`（可用环境变量 `CLAWDADDY_HOME` 覆盖）。

## 工作原理（简述）

- **AutoClaw 桌面端**：userData 位置可能被 `data-location.json` 重定向；凭据文件是 Electron safeStorage 密文（Windows 下为 `v10` 前缀 + DPAPI）。ClawDaddy 只按白名单读取凭据文件，不碰运行时的海量缓存。
- **浏览器登录态**：Chromium 系浏览器的 localStorage 是 LevelDB，值本身是明文（不是 DPAPI）；ClawDaddy 在只读副本上解析 `.log` / `.ldb`。
- **服务端权威**：签到金额、连签、资格全部由服务端下发，客户端只做与官方客户端同构的幂等提交（`client_request_id` UUID）。任务奖励只在 `completed` 状态才领取，避免把任务状态卡死。
- **刷新令牌轮换**：不少产品的 refresh token 是一次性轮换的，同一账号不要在多处同时刷新。

## 安全边界

- 所有数据只保存在本机 `%APPDATA%\ClawDaddy`，没有遥测、没有远端存储。
- token 以 DPAPI 加密落盘；日志和 UI 不输出完整 token。
- 不实现短信验证码自动化，不绕过风控，不触碰他人账号。
- 只读取你自己本机的凭据文件；导入前请确认是你自己的账号。

## 构建

需要 Go 1.22+ 和 Windows：

```powershell
go build -trimpath -ldflags "-s -w -H=windowsgui" -o ClawDaddy.exe .
```

交叉编译：

```bash
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -H=windowsgui" -o ClawDaddy.exe .
```

测试：

```powershell
go test ./...
```

## 目录结构

```
main.go                  WebView2 窗口 + JS↔Go 桥
ui/index.html            界面（内嵌）
internal/api/            各产品线协议客户端
internal/autoclaw/       AutoClaw 本机凭据定位/解密/扫描
internal/localscan/      Chromium localStorage LevelDB 解析
internal/browserlogin/   浏览器登录捕获会话
internal/core/           业务服务、签到、调度、导入
internal/store/          本地加密存储（DPAPI）
internal/workbuddy/      WorkBuddy 凭据、登录、协议
internal/minimax/        MiniMax 凭据、协议
internal/trae/           Trae
internal/qoder/          Qoder
internal/doubao/         豆包
internal/webline/        其他网页产品线
docs/                    机制说明与截图
```

## 许可

MIT，见 [LICENSE](LICENSE)。第三方组件声明见 [NOTICE](NOTICE)。
