# ClawDaddy v1.0.0 测试报告（TEST-REPORT）

> 测试日期：2026-12-08。环境：Linux 沙箱（go1.22.12 linux/amd64），交叉编译 Windows x64。
> 全部命令与输出可复现；UI 用 Playwright（mock bridge）截图断言。
>
> **第二轮（实测问题清单 2026-12-08）补充见第 6 节**：ZCode 包已移除（12/12 包）、
> P0/P1/§13 新增 12 个回归测试、UI 真实状态组合断言（ui_check.js，PASS=22 FAIL=0）。
> 审计指出的"ui-03 分组过滤 mock 与真实状态不符"已用真实状态组合重验（旧 mock 断言作废，见 §6.3）。

## 1. 命令与结果（规范 §8.1）

| 命令 | 结果 |
|---|---|
| `gofmt -l .` | **空**（全部格式化通过） |
| `go vet ./internal/...` | 无输出（通过） |
| `GOOS=windows go vet ./...` | 无输出（通过，含 root 包） |
| `go test ./internal/... -count=1` | **12/12 包全绿**（§13：internal/zcode 已整包移除） |
| `go test -race ./internal/core/ ./internal/store/ ./internal/workbuddy/ ./internal/minimax/ ./internal/browserlogin/ -count=1` | 全绿（无数据竞争） |
| `GOOS=windows GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags "-s -w -H=windowsgui" -o ClawDaddy.exe .` | 成功，7,567,360 字节（`-buildvcs=false`：git 仓库内外构建字节级一致，交付源码可复现） |

```
ok  clawdaddy/internal/api            0.010s
ok  clawdaddy/internal/autoclaw       0.017s
ok  clawdaddy/internal/browserlogin   0.677s
ok  clawdaddy/internal/core           0.349s
ok  clawdaddy/internal/doubao         0.002s
ok  clawdaddy/internal/localscan      0.004s
ok  clawdaddy/internal/minimax        0.004s
ok  clawdaddy/internal/qoder          0.002s
ok  clawdaddy/internal/store          0.036s
ok  clawdaddy/internal/trae           0.009s
ok  clawdaddy/internal/webline        0.007s
ok  clawdaddy/internal/workbuddy      0.004s
```

## 2. 本轮新增回归测试（fixture，不依赖真实账号/网络）

| 测试 | 覆盖 |
|---|---|
| `TestClassifyErrors` | 错误分类 11 种文本 → needs_relogin/network_error/rate_limited/unsupported；分类与自动签到禁止口径 |
| `TestStoreUnverifiedDisablesNeedsRelogin` | 失败候选分类入库：needs_relogin 停用、network_error 保持启用；重复导入不覆盖凭据 |
| `TestWbMergeProtection` | WorkBuddy 历史快照不覆盖最新凭据；更新候选被采纳；Host/SourcePath 落库 |
| `TestWbRefreshInvalidatedMarksRelogin` | 过期且无 refresh → 直接 needs_relogin 停用 |
| `TestCheckinAllSkipsRelogin` | 调度轮跳过停用/需重登账号并给出可见记录 |
| `TestParseISOTime` / `TestNormalizeCandMeta` | 时间双形态解析；元数据归一与不覆盖已有值 |
| `TestImportCandidatesRespectsSelection` | **勾选过滤**：只导所选；未勾选绝不入库（回归"选位置即全量导入"）；错误 scanID 明确报错 |
| `TestEmbedLoginSpecs` | AutoClaw 内嵌窗口 URL=autoglm 站点；WorkBuddy 走官方授权页；不支持线报错 |
| `TestClientPathVersionedRuntime` / `TestLatestVersionedExeCodeBuddy` | 启动器→运行时解析、多版本取最新、目录直填、语义化版本比较 |
| `TestSessionToAccountFromPluginLogin` | 官方登录同构会话 → 账号记录（含/不含账号信息两形态） |
| `TestAlignFromLocal*`（3 个） | MiniMax 刷新前对齐：UID 不匹配跳过（防链顶掉）、recordKey 不匹配跳过、无 key 独立链跳过 |
| `TestMaskers` / store 系列（既有） | 掩码口径、原子写、.bak 回落、加密往返、篡改检测 |

## 6. 第二轮测试证据（实测问题清单 2026-12-08）

### 6.1 修复前失败证据（旧代码实跑，规范 §7.2"修复前复现"）

```
$ go test ./internal/core/ -run 'TestP0' -count=1
--- FAIL: TestP0A_ExpiredCandidateNeverOverwrites
    --- FAIL: 到期时间相等的历史会话不得覆盖（实测 15:58 场景）
        p0_regress_test.go:93: 过期候选入库不得写 renewed（got renewed/登录态已从本机更新）
    --- FAIL: 账号库无到期时间、候选已过期 → 不得覆盖
        p0_regress_test.go:114: 过期候选覆盖了无到期时间的账号库凭据
--- FAIL: TestP0A_LogMentionsKeep
    p0_regress_test.go:161: 保留凭据时日志必须明确说明未覆盖
    p0_regress_test.go:164: 保留凭据时不得再报「凭据已更新」（误导）
--- FAIL: TestP0B_WbLoginSuccessReenablesAndEmits
    p0_regress_test.go:233: BUG-B：登录成功后账号必须自动复启用（实测需要手动启用）
    p0_regress_test.go:242: BUG-B：登录成功后必须 emitAccounts 刷新 UI（实测界面要关掉重开才显示）
--- FAIL: TestP0B_NewWbAccountEmits
--- FAIL: TestP0B_AutoClawVerifyAndStoreReenables
    p0_regress_test.go:287: BUG-B（AutoClaw）：验证入库成功后必须复启用
    p0_regress_test.go:293: BUG-B（AutoClaw）：原位更新后必须 emitAccounts
```

### 6.2 修复后全绿（P0/P1/§13 共 12 个新回归测试）

```
$ go test ./internal/core/ -run 'TestP0|TestP1|TestP13' -count=1 -v
--- PASS: TestP0A_ExpiredCandidateNeverOverwrites (0.00s)        # BUG-A：相等/零值/更旧三场景
--- PASS: TestP0A_LogMentionsKeep (0.00s)                        # BUG-A：日志口径
--- PASS: TestP0A_ExpiredNewAccountGoesNeedsReloginNoRefresh (0.00s)  # BUG-A：过期候选不自动 refresh
--- PASS: TestP0B_WbLoginSuccessReenablesAndEmits (0.00s)        # BUG-B：15:58→15:59 序列
--- PASS: TestP0B_NewWbAccountEmits (0.00s)                      # BUG-B：新账号 emit
--- PASS: TestP0B_AutoClawVerifyAndStoreReenables (0.00s)        # BUG-B：AutoClaw 线（mock 服务端）
--- PASS: TestP1C_EffectiveStateDerivation (0.00s)               # BUG-C/I：7 个真实状态组合
--- PASS: TestP1I_StartupSweepDisablesExpired (0.00s)            # BUG-I：启动清扫
--- PASS: TestP1J_LogDedupSuppressesStorm (0.00s)                # BUG-J：4 条风暴 → 1 条
--- PASS: TestP1K_NetworkErrorVerifiedReenables (0.00s)          # BUG-K：验证成功自动复启用
--- PASS: TestP1L_AccountViewCarriesUIState (0.00s)              # BUG-C：ui_state 下发
--- PASS: TestP13_ZCodeMigration (0.00s)                         # §13：备份后移除+幂等+密文断言
PASS  ok  clawdaddy/internal/core
```

全量回归：`go test ./internal/... -count=1` **12/12 包全绿**；`go test -race ./internal/core/ ./internal/store/` 全绿；
`gofmt -l .` 空；`go vet ./internal/...` 无输出；`GOOS=windows go build -trimpath -buildvcs=false -ldflags "-s -w -H=windowsgui"` 成功。

### 6.3 UI 真实状态组合断言（`scripts/ui_check.js`——直接抽取 index.html 内的真实函数执行，非复制品）

用实测清单「详情弹窗实测」表里的 6 个真实账号状态组合（含 bae 过期但 enabled+renewed、
MiniMax verify_failed、用户3203 network_error、停用+needs_relogin 旧账号）：

```
$ node scripts/ui_check.js
UI-CHECK PASS=22 FAIL=0
```

覆盖断言：需重新登录计数=3（bae/MiniMax/停用旧账号，BUG-C）；bae 状态点=凭据过期；
用户3203=网络异常；停用+需重登显示具体原因；WorkBuddy=Credits / MiniMax=积分 / AutoClaw=积分（BUG-D）；
无余额 → null 不是 0；RELOGIN_SUPPORTED 口径（BUG-F）；String.raw 路径渲染 `D:\Apps\WorkBuddy\WorkBuddy.exe`
（BUG-G，含旧写法丢反斜杠对照证据）；标题/侧栏带 build 标识（BUG-H）；16 条产品线计数一致；
ZCode 仅剩 1 处「已移除」说明、无产品线 key 残留（§13）。

### 6.4 第二轮构建产物

```
ClawDaddy.exe  ccc5d18d9d4a89488ee9c01a7cfa032fc3cf751a62ea576b0d93d359fb91f899（7,497,728 字节，
               go1.22.12 交叉编译；含 rsrc_windows_amd64.syso 图标+VERSIONINFO 1.0.0.0 资源）
内嵌 UI 与 source/ui/index.html 一致（go:embed 同源构建；exe 内含"额度未知"等新版文案）。
```

## 3. UI 测试（规范 §8.3：mock bridge + headless 截图）

脚本：`scripts/ui_shot.py`（Playwright，mock 全部 16 同步桥 + 27 异步桥，异步回包语义与真实 Go bindAsync 一致）。

| 截图 | 断言结果 |
|---|---|
| ui-01/08 总览（125%/100% DPI） | 分组渲染正常、空状态指引正常 |
| ui-02/09 账号管理 | **API 地址显示**（autoglm-api.zhipuai.cn / www.codebuddy.cn）✓ **重新登录按钮**（needs_relogin 卡）✓ 状态徽章（即将过期/已停用/正常）✓ |
| ui-03 需重新登录分组 | chip 过滤正确，坏账号集中可见 ✓（**更正**：第一轮此断言用的是 mock 状态，未覆盖"过期但 enabled"组合，实测失效；第二轮已用真实状态组合重验，见 §6.3） |
| ui-04 导入预览 | **过期候选默认未勾选**（红字标注）✓ 来源路径/会话类型/到期列显示 ✓ 全选计数正确 |
| ui-05 详情卡 | 固定字段全：产品线/显示名/状态/UID/**API 地址**/**来源路径+复制**/会话类型/Token 掩码/凭据到期+已失效/**最近签到**/来源/加入时间/**最近验证** ✓ 操作区含重新登录/切换客户端登录 |
| ui-06 运行日志 | `overflow-wrap:anywhere` 长行不溢出（scrollWidth==clientWidth）✓ 过滤/复制/清空按钮齐 ✓ |
| ui-07 设置页 | WbClientPath 填写说明（启动器或运行时均可）✓ 关于页版本动态 ✓ |

全局断言：`reloginBtn:true`、`hostShown:true`、`sourcePathShown:true`、`brandIcon:true`、`sideVer:v1.0.0`、`noEmoji:true`（全文无 emoji）。
JS 语法：`new Function(script)` 编译通过（无语法错误——BUG-008 类问题回归防线）。

## 4. exe 交付检查（规范 §9）

| 检查项 | 结果 |
|---|---|
| `.rsrc` 节 | 4,104 字节（图标 + VERSIONINFO）|
| VERSIONINFO | ProductName=ClawDaddy、FileDescription=ClawDaddy — 多产品线额度管家（0409/0804 双语言）、FileVersion 1.0.0 |
| 域名白名单 | 仅各产品官方 API（zhipuai/z.ai/codebuddy/minimax/trae/doubao/qoder/bigmodel/webline 各线）+ microsoft（WebView2 提示文案）+ localhost；**无未知外联** |
| 日志脱敏 | 全库 Log 调用点审计无 token 明文；UI 视图清空凭据密文 |
| 凭据落盘 | `dpapi:v1:` / `local:v1:` 前缀加密（store_test 覆盖篡改检测） |
| 数据目录权限 | 0700 目录 / 0600 文件（AtomicWrite） |
| 导出错误密码 | 明确报"解密失败：导出密码错误或文件已损坏"，不写空文件（v2_test 覆盖） |

## 5. SHA256 与可复现构建

```
ClawDaddy.exe            03fe112ee202f55d6bee7f0bf89bf5a6af359f8b8f20fc9bb5e2e387bd2d0a99
ClawDaddy-v1.0.0-dev-20261208-full.zip   f5b54993fb885224335016c9fc5fbd67c49dccbc2d5756a91964a84357f9844a
```

闭环验证：交付 zip 内 source/ 在独立目录按 README 命令重新构建 → 产物 SHA256 与交付 exe **字节级一致**（`03fe112e…`）。
完整校验清单见包内 `SHA256SUMS.txt`。
