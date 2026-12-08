# ClawDaddy v1.0.0

首发版本（2026-12-08）。Windows 桌面端的多产品线额度管家，Go + WebView2 单文件 GUI。

## 产品线

AutoClaw、WorkBuddy（国内 / 国际）、MiniMax、Trae、Qoder（国内 / 国际）、豆包、妙手 CatPaw、讯飞 Loomy、Mirasim、ModelScope、LongCat、小米 MiMo、River、Token Harbor。

## 功能

- **多账号统一管理**：一个账号一张卡片，按产品线分组，显示额度、到期时间、今日领取状态和 API 地址。
- **每日自动签到**：定点时间 + 随机抖动 + 失败退避；也可以只签单个账号、单个产品线，或全部签到。
- **额度与过期提醒**：钱包批次聚合、即将过期积分、任务奖励、积分流水。
- **多账号切换**：网页版一键写入登录态；WorkBuddy 客户端冷切换。
- **本机登录态导入**：AutoClaw 桌面端凭据（DPAPI）、浏览器 localStorage、WorkBuddy / MiniMax / Trae / Qoder 等客户端；也支持自选目录/文件。
- **浏览器登录捕获**：AutoClaw 网页版、WorkBuddy 官方插件授权、Qoder 设备码、MiniMax 设备码。
- **本地加密存储**：token 使用 Windows DPAPI 加密；支持带密码的加密导入/导出备份。
- **深色 GUI，单文件 exe**；开机自启可选。

## 安全边界

- 数据只保存在本机 `%APPDATA%\ClawDaddy`，没有遥测和远端存储。
- token 以 DPAPI 加密落盘，日志和 UI 不输出完整 token。
- 不实现短信验证码自动化，不绕过风控，不触碰他人账号。

## 技术栈

- Go 1.22+
- WebView2（go-webview2）
- Windows DPAPI / `golang.org/x/sys`
