# MAINTENANCE.md —— 维护台账

> 接手前先读本页，再按 AGENTS.md 定位对应专档。每次交付后更新状态与下一步。

## 一、身份

| 项 | 值 |
|---|---|
| 插件 | `magpie-croli` |
| 显示名 | `Croli 免费模型 Croli Free Models` |
| provider | `croli` |
| 当前版本 | `0.1.13`（GitHub 源码与 Release，未发 npm） |
| 上游脚手架 | `MYCF711/magpie-plugin-scaffold` v0.3.14 / `d4c7a5014f64f3582b92a9a3e543949b57c6e96c` |
| 定位 | 静态表 8 条按上游目录实时过滤，本机设备签名直通，零客户端提示词注入 |

## 二、当前状态（2026-12-05）

```text
分支        main（GitHub juyou1/magpie-croli，上游 MYCF711/magpie-croli）
版本        0.1.13（模型调用网络重试：socket 断流 / 502 / 503 / 504 换连接重试）
发布状态    GitHub 源码与 Release；无 npm
```

| 资产 | 数量 |
|---|---:|
| `src/` 模块 | 34 个 |
| `tests/` | 35 个 / 439 条 |
| 对外模型 | 静态表 8 个，按上游目录过滤后展示 |
| 图片实测 | 4 / 4 通过 |
| 独立流式实测 | 4 / 4 通过 |

已验证：

- `node scripts/check.mjs`：45 通过 / 0 警告 / 0 失败；
- `node --test`：439 通过 / 0 失败；`npm run test:ci`（无本机设备凭据）同样 439 通过；
- `node scripts/check-ua.mjs .` 与 `check-error-codes.mjs`：0 失败；`check-docs` 4 通过；
- `node scripts/privacy-scan.mjs`：PASS；
- `npm pack --dry-run`：119 个文件，含 README、CHANGELOG、docs、测试与 Croli 适配层；
- `scripts/verify-live.mjs`：只给网关 Key、登录文件路径不存在时，当时那四个模型仍全部完成流式调用
  （**0.1.5 时代记录**，见下方「本版未复验」）；
- `scripts/verify-host.mjs`：真实 Magpie 宿主目录精确四项，四个宿主流式请求全部通过（同上）；
- 账户验证：签到、邀请码复用、`verify-account.mjs` 均曾真实通过，证据不含 token（同上）；
- 图片探针：当时四个模型均正确读出 `MAGPIE`（同上）。

**本版未复验（0.1.11 吸收时的真实状态）**：

- 上游在线实测一条都没重跑 —— 吸收当天这台机器上**没有可用的 Croli 设备凭据**
  （`secret:free-device-key.croli` 不在凭据管理器里），因此：
  - 设备签名的端到端可用性**未实测**（只验证了签名算法、canonical、验签与注入路径的单元测试）；
  - `/v1/models` 的实时条数、各模型当前状态**未复验**；README 里那一列是引用 2026-11-30 的实测，
    不是本版当场验过的；
  - `scripts/verify-live.mjs` / `verify-host.mjs`（真机四模型）本版**未重跑**。
- 本机能确认的只有：无凭据时请求返回明确的 400（不是登录失效）、
  网关在无签名时确实回 `403 access_denied`（所以签名确实是必需的）。

## 三、下一步

- 独立审查发现的“部分模型 Key 也可导入”major 已修复并回归验证。
- `0.1.1` 独立审查已放行，宿主已重载；`hasRefresh=true`、到期时间已落盘，今日签到/首聊均领取，邀请窗口真实可见。
- `0.1.2` 修复 `.plugin-options.top` 与页头 `.top` 的 46px 限高冲突：仅邀请紧凑置顶，其余两项下移；当前二进制资源几何测试由重叠 114.9px 变为间距 30px。
- `0.1.3` 默认使用 magpie 首选账号作为邀请源，真实本机默认链接与注册授权链接一致；真实邀请码只在本机缓存，不进 Git。
- `0.1.5` 对照百智云 `invite-policy` 改为 `inviteSource` 下拉：默认首选、指定账号、最新账号或手动码，记住选择；`ask()` 按 uid 取码，`authorize()` 零出站，真实本机默认链接不变。
- 官方 Magpie `.plugin-options.top` 的 46px 冲突已提交 `yetone/magpie#7353`，完整说明暂放模型下方，待上游修复后恢复多项完整置顶。

## 四、硬约束

- 不启动、关闭或重启 Croli / magpie 作为实现手段。
- 不把 magpie 全局 `proxy` 指向本机临时端口。
- 不把真实 Key、JWT、用户账号或本机路径写进仓库。
- 不添加、删除或改写调用方 system、messages、tools 与 schema。
- 不将消耗积分的模型误标为永久免费。
- 代码交付必须重新跑完整检查、测试、脱敏和 pack；真实行为改动还要重跑在线 live（`scripts/verify-live.mjs`），并如实记录哪些没跑。

## 五、给接手者的最短路径

1. 读 `README.md` 与 `docs/internals.md`；
2. 读 `index.mjs`、`src/croli.mjs` 和对应测试；
3. `git status` 核实未提交改动；
4. 修改后跑完整交付门并更新本文件。
