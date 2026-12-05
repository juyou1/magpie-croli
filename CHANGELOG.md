# 更新记录

## 0.1.13 — 2026-12-05

**模型调用网络重试：socket 断流 / 502 / 503 / 504 自动换连接重试**

- `forwardRequest` 之前是单次 fetch、无重试，线路或上游渠道间歇断（`socket connection was closed` / `502 Bad Gateway` / `503 No available channel` / `504`）时直接变成硬错误甩给用户。现与登录 `fetchJsonRetry` 同一套策略：最多 3 次、每次新建连接重选 IP、退避 1s/2s，躲开丢包的那个 Cloudflare IP。
- 200 / SSE 一旦拿到响应头就原样返回，绝不读流（保持流式不被破坏）；用户取消或总超时触发后不再重试；401 / 400 / 403 等业务错误一次都不重试；重试耗尽仍 5xx 时原样返回最后那次（body 可读，错误语义不丢）。
- 新增 5 条回归用例（502→重试→200、持续 502→3 次、连接掐断→重试→200、业务错误不重试、用户取消不重试）；`node --test` 463/463、CI（`CROLI_DEVICE_KEY_DISABLE=1`）463/463。

## 0.1.12 — 2026-12-05

**云端 / Docker 部署支持设备签名（导出本机设备私钥带过去）**

- 网关对每个请求强制设备签名，私钥只在装了官方客户端的 Windows 本机凭据管理器里；云端读不到，粘贴 Token 换到的网关 Key 也无法签名，报「未找到 Croli 设备凭据」。
- `loadDeviceIdentity()` 新增可移植私钥源：`CROLI_DEVICE_KEY_PKCS8`（直接给 PKCS#8 base64 或 PEM）或 `CROLI_DEVICE_KEY_FILE`（指向含同样内容的文件）。显式提供者优先，都没给才回退本机 Windows 凭据；私钥仍只在进程内缓存，不落盘。显式私钥无效时报 `croli_device_key_invalid`，不误报「未找到凭据」。
- 新增 `scripts/export-device-key.mjs`：在 Windows 本机读出设备私钥打到 stdout（device_id 打到 stderr），供云端设置上述环境变量。
- 「粘贴客户端 Token 导入」新增第三栏「设备私钥」（可选）：粘贴 `croli-device.key` 内容（PKCS#8 base64 或 PEM），登录时本地校验后存进账号 `metadata.croliDeviceKey`，随凭证保存、续期保留；`forwardRequest` / `fetchLiveModels` 优先用它签名。优先级：登录粘贴 > 环境变量 > 本机凭据。云端从此纯粘贴即可，无需设环境变量或装客户端。
- 新增 `deviceIdentityFromText()`（按内容缓存身份）；新增 9 条回归用例（云端 env / 文件 / PEM 与优先级 / 无效私钥 / 粘贴保存与签名 / 无效私钥快速失败 / 目录签名 / 文本解析与缓存）。

**修复沙箱宿主下设备凭据误报缺失**

- magpie 把插件子进程关进沙箱（`LingxiSandboxUsers`），`%TEMP%` 不可写时 `Add-Type` 编译 C# 落临时文件被拒（`UnauthorizedAccessException`），脚本中止后误报「未找到 Croli 设备凭据」。`readCredentialFromWindows()` 现在探测可写临时目录，把子进程 `TEMP/TMP` 指到宿主 `plugin-work`（正常环境 `%TEMP%` 可写时原样不动）；`powershell.exe` 先用 `SystemRoot` 绝对路径再回退裸名，净化 PATH 下不再 ENOENT。

**第一种登录方式改为手动粘贴客户端 Token**

- 「从本机 Croli 登录态导入 API Key」改为「粘贴客户端 Token 导入 API Key」：magpie 跑在云端 / Docker 时读不到本机 `auth.json`，现在直接粘贴 `access_token`（或整份 `auth.json` 内容）即可换取网关 Key；可选粘贴 `refresh_token` 保留自动续期。
- 新增 `importPastedKey()`，与 `importDesktopKey()` 共用换取与映射逻辑；本机导入函数保留，邀请注册流程不受影响。
- 登录换取网关 Key 增加自动重试：到 Cloudflare 的线路时通时断（同域名两个 IP 随机丢包），单次 12s 超时后新建连接重选 IP，最多 3 次；401/404 等业务错误不重试。

## 0.1.11 — 2026-12-02

**吸收二改维护版 0.1.8–0.1.10：恢复免费模型调用（设备签名）、登录续期不再掉线、客户端门槛不再误伤账号**

本仓库上一版是 0.1.7；qaz139688/magpie-croli（同一项目的二改维护版，MIT）在这期间发了三个版本。
这一版把它们的功能改动一次性吸收回来，并在吸收时逐条核过代价 —— 有代价的做法没抄，改法与理由见本节末尾。

### 设备签名（原 0.1.10）

- 新增 `src/device-sign.mjs`：读本机 Croli 客户端注册的设备私钥（Windows 凭据管理器
  `secret:free-device-key.croli`，PKCS#8 ECDSA P-256），按网关要求算每次请求的设备签名，
  补齐 `x-croli-device-id` / `x-croli-timestamp` / `x-croli-nonce` / `x-croli-signature` 四个头。
  `device_id` = `sha256(0x04||X||Y)`，签名串是六行、以换行（LF）连接的 canonical，`base64url(DER)`。
- `forwardRequest` 转发前统一重签，并丢掉外部透传的旧设备头（透传会变成
  `missing_signature` / `bad_signature`）。`OFFICIAL_UA` 换成官方客户端的 Firefox 140 串。
- `/v1/models` 也走同一套签名。之前目录请求不带签名被上游按旧客户端回 403，
  插件只能回退静态表，导致已下架的 `gpt-6-luna` / `grok-4.6` 一直出现在模型列表里。
- 设备凭据缺失时返回明确的 400 文案（说清「去装/登录客户端」，不是登录失效），不标账号。

### 客户端门槛识别（原 0.1.9）

- 上游 2026-11-26 给免费池加了服务端设备校验，网关 Key 直连一律 `403 access_denied`。
  `src/status.mjs` 现在把这类 403 翻译成 `404 model_not_found`（`type: croli_device_gate`、
  `vendorCode: access_denied`），保留上游原文，并写清「不是 Key 失效、不用重新登录」。
  这条 404 只搁置这一个模型，渠道组能正常落到下一个供应商。
- 真登录失效的 403（含「未登录 / not_logged_in」等文案）仍原样透传，不受影响。

### 登录续期持久化（原 0.1.10）

- Clerk `refresh_token` 是一次性轮换的：刷新成功后先把新 access/refresh token
  **原子写回本机 Croli `auth.json`**，再拿新 JWT 换网关 Key；
  relay 临时失败保留旧 `csk_` Key，不把一次网络错误当成登录失效。
  官方客户端先续过期时直接采用它的新 token，不再消耗一次 refresh。
- `refreshLead` 从 5 分钟提到 6 小时：实测 Clerk 会话有效期 24 小时，
  笔记本合盖/休眠错过 5 分钟窗口就会直接掉登录。

### 签到与任务（原 0.1.8）

- `CORE_MODEL_IDS` 去掉上游已下架的 `gpt-6-luna`，改为 `DeepSeek-V4.1-Flash` + `claude-opus-5.5`。
  旧判据会让所有正常账号登录时报「免费资源中没有可用的 Croli 网关 Key（缺核心模型）」。
- `auth.checkin` 签到成功后顺带结算当日「每日首次对话」：服务端只需账户凭证上报一次
  `agent_turn_completed` 事件即可自动发放，上报失败不影响签到结果。
  真实对话完成后的上报逻辑保留，eventId 按周期幂等，不会重复领取。

### 测试与文档

- 设备身份支持注入：`deviceSignHeaders({ identity })`、`forwardRequest(..., { deviceIdentity })`、
  `CroliAuthPlugin({}, { deviceIdentity })`；测试用 `generateKeyPairSync` 现场造密钥，
  绝不读真实凭据，所以没有客户端私钥的 Linux runner 也能跑全套。
- 新增 `tests/device-sign.test.mjs`（`device_id` 算法、六行 canonical、验签），
  以及登录持久化、relay 失败保留 Key、官方客户端先续期三条用例。
- 新增 `npm run test:ci`（`CROLI_DEVICE_KEY_DISABLE=1`）模拟 GitHub 的无本机凭据环境；
  `pre-push` 全档改用它，避免「本地全绿、CI 语义测试红」。
- `src/` 34 个模块 / `tests/` 35 个文件 / 439 条用例；
  `node scripts/check.mjs` 45/45、`check-ua` 0 失败、`privacy-scan` 0 处、`check-docs` 全过。

### 吸收时改掉的三处（没照抄）

- **设备私钥不落盘。** 二改版把 PKCS#8 明文缓存到 `~/.cache/magpie/croli-device-key.json`
  以免每次读凭据（一次 PowerShell 握手实测 0.9 秒）。代价是私钥以明文留在用户目录，
  而 Node 的 `mode: 0o600` 在 Windows 上只有一个只读标志、挡不住同用户进程。
  改成**只在进程内缓存**：多花那 0.9 秒（且只在本进程第一次签名时花），私钥仍只在凭据管理器里。
- **不写死「6 个在线模型」这类会过期的事实。** 那 6 条是二改版 2026-11-30 的实测，
  本次吸收没有客户端凭据、无法复验。README 改成「静态表 8 条，按上游目录实时过滤」，
  并注明那一列状态的来源与日期；权威读数交给 `magpie provider models croli`。
- **仓库身份仍是我们自己的。** 二改版把 `repository` / `homepage` / 安装命令都指向了
  `qaz139688/magpie-croli`。本仓库保持 `MYCF711/magpie-croli` 不变，
  二改版的贡献按 MIT 在 [NOTICE.md](./NOTICE.md) 里署名。

## 0.1.7 — 2026-11-21

**核心判据去掉不可服务的 `grok-4.6`；模型数量文案改为不写死**

- `CORE_MODEL_IDS` 从 4 条降到 3 条（`DeepSeek-V4.1-Flash` / `gpt-6-luna` / `claude-opus-5.5`）。
  实测 `grok-4.6` 既不在 `GET /v1/models` 返回里，直连也只会回
  `503 No available channel for model grok-4.6 under group default` ——
  把当前完全不可服务的模型放进登录判据，等于让登录成败依赖一个随时会被上游删掉的名字。
  它仍留在 `MODEL_SPECS` 里参与排序，活目录会按 `/v1/models` 自动过滤掉。
- `package.json` 的 `description` 与 `docs/internals.md` 里「四个模型」的旧说法改为不写死数量，
  并补上新增四项只实测了文本、窗口字段是文档值。
- 版本 0.1.6 → 0.1.7。

## 0.1.6 — 2026-11-21

**按账号实际资源补齐模型；登录判据改用核心模型**

- 模型表从 4 个扩到 8 个：新增 `gpt-6.1-sol`、`gpt-5.6-sol`、`gpt-5.6-luna`、`claude-sonnet-5`，全部在本机实测可达（5.1s / 3.3s / 3.9s / 6.1s 回 PONG）。
- 登录判据从「资源必须覆盖全部规格」改为「覆盖 `CORE_MODEL_IDS`」：原先只要上游增减一个模型，正常账号就会被判成没有可用网关 Key 而登录失败；现在其余规格只参与排序。
- 未纳入的模型，附实测结论：`gpt-6-astra` 上游回答「价格尚未配置」，`gemini-4-argon` 超时，`deepseek-v4.1-flash` 与 `claude-fable-5-2` 返回区域/套餐限制，`DeepSeek-V4.1-Flash` 在免费额度下返回 402。
- 新增几项的 `context` / `output` 为文档字段（代码只读 id 与 name），上游未公布窗口，按同族口径填写并在注释标明待实测订正。

## 0.1.5 — 2026-11-20

**对照百智云实现邀请来源选择**

- 「首选账号作为邀请源」改为 `invite_preferred`，默认开启，保留完整说明；三个选项暂都放在模型下方，避免 Magpie 置顶 46px 冲突。
- 登录第一问改为 `inviteSource` 下拉：最新账号、指定账号或手动邀请码；默认把 Magpie 首选账号排在第一项并记住用户选择。
- `ask()` 只获取所选账号自己的邀请码，`authorize()` 复用同一快照、零出站；关闭开关后自动使用最新账号。
- 手动分支才显示自由输入，预留码与账号选择分别保存；外部 URL、token 和网关 Key 仍被拦截。
- 新增选择器/账号隔离/记忆/关闭回退测试，30 项相关测试通过；真实本机默认下拉、首选账号、原邀请链接和选择记忆均验证通过。

## 0.1.4 — 2026-11-20

**GitHub 公开发布与发布门禁**

- 源码公开到 `MYCF711/magpie-croli`；真实邀请码、账户 ID、token 和本机验证目录均未进入仓库。
- Release workflow 的 npm 步骤改为只有仓库变量 `PUBLISH_NPM=true` 时才执行，默认只发 GitHub 源码与 Release，避免意外发布 npm。
- 更新 `ossf/scorecard-action` 到 `v2.6.0`；Action 主版本检查通过。
- 424 项测试、45 项脚手架检查、文档、脱敏、116 文件打包与独立邀请审查全部通过。

## 0.1.3 — 2026-11-20

**首选邀请源与公开发布准备**

- 新增「首选账号作为邀请源」开关，默认开启；保留现有邀请码，始终 `rotate:false`。
- 新增「使用邀请链接注册并导入」登录方式，按宿主真实 `ask → authorize(undefined)` 流程使用默认邀请链接。
- 邀请源顺序：magpie 首选账号 → 最近首次见到的账号 → 用户手动预留码；首选缺失时不静默换到其他账号。
- 手动输入支持官方邀请链接或邀请码，拒绝外部 URL、JWT、refresh token 和网关 Key；预留码不被自动覆盖。
- 账号索引只保存稳定 uid 的散列文件名与首次/最近见到时间；真实邀请码仅存本机缓存，不进入 Git 仓库。
- 新增 4 项邀请源测试，27 项相关测试通过；真实本机默认链接与注册授权链接一致。

> 关于 `0.1.0`–`0.1.2`：这三个版本早于本仓库的第一个提交（`d97342f`，版本号已经是 `0.1.3`），
> 所以它们**没有对应的 commit 和 tag**，`check-maintenance` 会一直把它们列为「有 CHANGELOG 节但没有 tag」。
> 这不是漏发，是历史边界：当时的改动没有进入 git 历史，无法补 tag。

## 0.1.2 — 2026-11-20

**供应商卡片布局修复**

- 修复三个 `placement:"top"` 选项压入模型区的问题。
- 根因是 Magpie 的 `.plugin-options.top` 与页头 `.top { height:46px }` 类名冲突。
- 「自动邀请链接」保留为唯一的紧凑置顶项，不显示第二行描述；「自动签到与每日任务」「回传 Token 用量」移到模型下方，三个独立开关全部保留。
- 使用当前 Magpie 二进制内嵌资源做浏览器几何验收：修复前重叠 114.9px，修复后间距 30px；减少动画与正常动画两种模式均通过。

## 0.1.1 — 2026-11-20

**账户任务与邀请**

- 新增 `placement: "top"` 的「自动签到与每日任务」「自动邀请链接」开关。
- 接入每日签到（100 积分）、每日首次真实对话（200 积分）和任务状态读取。
- 只有非流式响应确认 choices、SSE 完整 flush 后才上报 `agent_turn_completed`，不伪造任务进度。
- 接入官方稳定邀请码与 `https://www.croli.net/invite/?code=...` 链接展示；固定 `rotate:false`，不自动换码。
- 邀请缓存仅包含公开 code、URL 和奖励统计，不含 JWT、refresh token 或网关 Key。
- 一次性导入现在保存 Clerk refresh token 与到期时间，支持 single-flight 续期、token 轮换和桌面端新 token 冲突恢复。
- 额度、签到或邀请失败均不影响模型调用；纯 API Key 仍保持原生直通。
- 新增 14 项账户专项测试，38 项相关测试通过；覆盖无 refresh 的 A/B 隔离、Clerk sub 校验、污染缓存、降级显示与 null 截断分片。

## 0.1.0 — 2026-11-20

**初始版本**

- 基于 `MYCF711/magpie-plugin-scaffold` v0.3.14 / commit `d4c7a5014f64f3582b92a9a3e543949b57c6e96c` 创建。
- 暴露 `DeepSeek-V4.1-Flash`、`gpt-6-luna`、`claude-opus-5.5`、`grok-4.6` 四个实测可用模型。
- 支持原生 `csk_...` API Key 和一次性本机登录态导入；运行时不依赖 Croli 客户端或 OAuth 刷新。
- 请求只处理鉴权、模型前缀和流式 usage，不添加或删除官方客户端/调用方提示词。
- 四模型流式响应、`[DONE]`、usage 和图片输入均完成真实验证；安装后也全部通过真实 Magpie 宿主调用。
- 支持可选真实积分/试用额度显示、模型级错误分类和 SSE 原样返回。
- 保留九项 Magpie 钩子与脚手架通用模块，405 项离线测试通过。
