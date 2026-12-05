// Croli 网关适配层。运行时只使用已保存的网关 Key，不启动或读取官方客户端。
import { readFile } from "node:fs/promises"
import { homedir } from "node:os"
import { join } from "node:path"

import { rawCredentialOf } from "./credential.mjs"
import { CODES, OFFICIAL_UA, errorResponse, errorText, readBody } from "./http.mjs"
import { deviceSignHeaders, deviceIdentityFromText } from "./device-sign.mjs"
import { ensureStreamUsage, rewriteJsonBody, stripModelPrefix } from "./request-rewrite.mjs"
import { rewriteRefusal } from "./status.mjs"

export const PROVIDER = "croli"
export const BASE = "https://ds.croli.net/v1"
export const RELAY_SEARCH = "https://api.croli.net/relay/api/relay/search"
export const CREDITS_BALANCE = "https://ds.croli.net/credits/v1/account/balance"

// 上游渠道/线路暂时不可用、可换一条新连接重试的状态码（免费池间歇异常，见 CORE_MODEL_IDS 注释）。
const RETRIABLE_STATUS = new Set([502, 503, 504])

/**
 * 账号可用性判据：登录时只要求中转资源覆盖这几个。
 *
 * 其余规格只参与排序 —— 上游增减模型不会再把一次正常的登录误判成失败。
 *
 * ⚠ `grok-4.6` **不在这里**：2026-11-20 实测它既不在 `GET /v1/models`
 * 的返回里，直连也只会拿到 `503 No available channel for model grok-4.6
 * under group default`。把「当前完全不可服务」的模型放进核心判据，
 * 等于把登录的成败挂在一个随时会被上游删掉的名字上 —— 正是这条判据要消灭的脆性。
 * 它仍留在 `MODEL_SPECS` 里参与排序，活目录会按 `/v1/models` 自动把它过滤掉。
 */
export const CORE_MODEL_IDS = Object.freeze([
  "DeepSeek-V4.1-Flash",
  "claude-opus-5.5",
])

// context / output / efforts 目前只作文档用途（代码只读 id 与 name）。
// 新增几项的上游窗口未公布，先按同族口径填写，实测后再订正。
export const MODEL_SPECS = Object.freeze([
  { id: "DeepSeek-V4.1-Flash", name: "DeepSeek V4.1 Flash", context: 1_048_576, output: 384_000, efforts: ["low", "medium", "high"] },
  { id: "gpt-6-luna", name: "GPT-6 Luna", context: 1_050_000, output: 128_000, efforts: ["low", "medium", "high"] },
  { id: "gpt-6.1-sol", name: "GPT-6.1 Sol", context: 1_050_000, output: 128_000, efforts: ["low", "medium", "high"] },
  { id: "gpt-5.6-sol", name: "GPT-5.6 Sol", context: 1_000_000, output: 128_000, efforts: ["low", "medium", "high"] },
  { id: "gpt-5.6-luna", name: "GPT-5.6 Luna", context: 1_000_000, output: 128_000, efforts: ["low", "medium", "high"] },
  { id: "claude-opus-5.5", name: "Claude Opus 5.5", context: 1_000_000, output: 128_000, efforts: ["low", "medium", "high"] },
  { id: "claude-sonnet-5-5", name: "Claude Sonnet 5.5", context: 1_000_000, output: 128_000, efforts: ["low", "medium", "high"] },
  { id: "grok-4.6", name: "Grok 4.6", context: 500_000, output: 450_000, efforts: ["low", "medium", "high"] },
])

function fail(message, status, code) {
  return Object.assign(new Error(String(message)), { status, code })
}

function cleanSecret(value) {
  const secret = String(value ?? "").trim()
  if (!secret || secret.length > 4096 || /[\u0000-\u001f\u007f]/.test(secret)) return ""
  return secret
}

export function gatewayKeyOf(auth) {
  return cleanSecret(rawCredentialOf(auth))
}

function assertKey(auth) {
  const key = gatewayKeyOf(auth)
  if (!key) throw fail("未配置 Croli 网关 API Key", 401, CODES.signInRequired)
  if (/^eyJ[A-Za-z0-9_-]+\./.test(key)) {
    throw fail("这里需要 csk_ 网关 Key，不是 Croli 登录 JWT；请用一次性导入或改填网关 Key", 401, CODES.signInRequired)
  }
  return key
}

// 登录时粘贴的设备私钥存在账号 metadata.croliDeviceKey，随凭证一起被宿主保存/续期。
// 有就用它签名（云端就靠这条），没有返回 undefined 交给 deviceSignHeaders 回退 env/本机凭据。
function accountDeviceIdentity(auth) {
  const stored = auth?.metadata?.croliDeviceKey
  if (!stored) return undefined
  return deviceIdentityFromText(stored)
}

// 测试注入的 deviceIdentity 优先；否则用账号粘贴的私钥；都没有才回退本机/env。
function resolveSignIdentity(auth, deviceIdentity) {
  return deviceIdentity !== undefined ? deviceIdentity : accountDeviceIdentity(auth)
}

function authHeaders(key, json = false) {
  return {
    "user-agent": OFFICIAL_UA,
    accept: "application/json",
    authorization: `Bearer ${key}`,
    ...(json ? { "content-type": "application/json" } : {}),
  }
}

async function fetchJson(url, { key, fetchImpl = fetch, timeoutMs = 30_000, method = "GET", body, extraHeaders = {} } = {}) {
  let response
  try {
    response = await fetchImpl(url, {
      method,
      headers: { ...authHeaders(key, body !== undefined), ...extraHeaders },
      ...(body !== undefined ? { body: typeof body === "string" ? body : JSON.stringify(body) } : {}),
      signal: AbortSignal.timeout(timeoutMs),
      redirect: "error",
    })
  } catch (error) {
    const timeout = error?.name === "TimeoutError" || error?.name === "AbortError"
    throw fail(`Croli 接口${timeout ? "超时" : "网络错误"}：${error?.message ?? error}`, timeout ? 504 : 503, timeout ? CODES.upstreamTimeout : CODES.upstreamUnavailable)
  }
  const data = await readBody(response)
  if (!response.ok) {
    const message = errorText(data) || `Croli 接口返回 HTTP ${response.status}`
    throw fail(message, response.status, data?.error?.code || data?.code || (response.status === 401 ? CODES.sessionExpired : CODES.upstreamError))
  }
  if (!data || typeof data !== "object" || Array.isArray(data) || data._text) {
    throw fail("Croli 接口没有返回有效 JSON", 502, CODES.upstreamError)
  }
  return data
}

/**
 * 登录换取专用重试：到 Cloudflare 的线路可能时通时断（同一域名两个 IP 都会随机丢包），
 * 一次超时不代表失败。每次重试新建连接、重新选 IP；只对超时 / 网络错误重试，
 * 401/404 等业务错误立即抛出。单次 12s，最多 3 次，总耗时封顶约 39s。
 */
async function fetchJsonRetry(url, opts, { attempts = 3, timeoutMs = 12_000 } = {}) {
  let lastError
  for (let attempt = 0; attempt < attempts; attempt++) {
    try {
      return await fetchJson(url, { ...opts, timeoutMs })
    } catch (error) {
      lastError = error
      const retriable = error?.status === 504 || error?.status === 503
      if (!retriable || attempt === attempts - 1) throw error
      await new Promise((resolve) => setTimeout(resolve, 1000 * (attempt + 1)))
    }
  }
  throw lastError
}

export async function fetchLiveModels(auth, { fetchImpl = fetch, deviceIdentity } = {}) {
  const key = assertKey(auth)
  const url = `${BASE}/models`
  const data = await fetchJson(url, {
    key,
    fetchImpl,
    // /v1/models 也走设备门槛：不签名会被上游当成旧客户端直接 403（access_denied）。
    extraHeaders: deviceSignHeaders({ sk: key, method: "GET", url, body: null, identity: resolveSignIdentity(auth, deviceIdentity) }),
  })
  if (!Array.isArray(data.data)) throw fail("Croli /models 缺少 data 数组", 502, CODES.upstreamError)
  const present = new Set(data.data.map((row) => row?.id).filter(Boolean))
  return MODEL_SPECS.filter((spec) => present.has(spec.id)).map((spec) => ({ id: spec.id, name: spec.name }))
}

export async function exchangeRelayKey(jwt, { fetchImpl = fetch } = {}) {
  const token = cleanSecret(jwt)
  if (!/^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token)) {
    throw fail("Croli auth.json 中没有有效 access_token", 401, CODES.sessionExpired)
  }
  const data = await fetchJsonRetry(RELAY_SEARCH, { key: token, fetchImpl })
  const resources = Array.isArray(data.resources) ? data.resources : []
  const candidates = resources.map((resource) => {
    const key = cleanSecret(resource?.sk ?? resource?.apiKey)
    const endpoint = String(resource?.url ?? resource?.endpoint ?? "").replace(/\/+$/, "")
    const models = Array.isArray(resource?.models) ? resource.models : []
    const matches = MODEL_SPECS.filter((spec) => models.includes(spec.id)).length
    const coreMatches = CORE_MODEL_IDS.filter((id) => models.includes(id)).length
    return { resource, key, endpoint, matches, coreMatches }
  }).filter((item) => item.key && item.endpoint === BASE && item.coreMatches === CORE_MODEL_IDS.length)
    .sort((a, b) => b.matches - a.matches)
  if (!candidates.length) throw fail("免费资源中没有可用的 Croli 网关 Key（缺核心模型）", 404, CODES.modelNotFound)
  const selected = candidates[0]
  return { key: selected.key, endpoint: selected.endpoint, matchedModels: selected.matches }
}

function jwtPayload(token) {
  try {
    const part = token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")
    return JSON.parse(Buffer.from(part, "base64").toString("utf8"))
  } catch {
    return {}
  }
}

export function defaultCroliAuthFiles(env = process.env) {
  if (env.CROLI_AUTH_FILE) return [env.CROLI_AUTH_FILE]
  const files = []
  if (env.APPDATA) files.push(join(env.APPDATA, "croli", "auth.json"))
  files.push(join(homedir(), ".config", "croli", "auth.json"))
  return [...new Set(files)]
}

/** 把一份登录态文档（access_token / refresh_token / expires_at）换成独立网关 Key。 */
async function exchangeAuthDocument(document, { fetchImpl, source }) {
  const exchanged = await exchangeRelayKey(document.access_token, { fetchImpl })
  const payload = jwtPayload(document.access_token)
  const expiresAt = Number(document.expires_at) > 0 ? Number(document.expires_at) * 1000 : Number(payload.exp) > 0 ? Number(payload.exp) * 1000 : 0
  return {
    ...exchanged,
    uid: String(payload.sub || ""),
    refreshToken: cleanSecret(document.refresh_token),
    expiresAt,
    metadata: {
      kind: "croli-gateway-key",
      userId: String(payload.sub || ""),
      croliAccessToken: document.access_token,
      ...(expiresAt ? { croliExpiresAt: new Date(expiresAt).toISOString() } : {}),
    },
    source,
  }
}

export async function importDesktopKey({ authFile, fetchImpl = fetch, env = process.env } = {}) {
  const files = authFile ? [authFile] : defaultCroliAuthFiles(env)
  let document
  let source
  let lastError
  for (const file of files) {
    try {
      document = JSON.parse(await readFile(file, "utf8"))
      source = file
      break
    } catch (error) {
      lastError = error
    }
  }
  if (!document) throw fail(`没有读到 Croli 登录态：${lastError?.message ?? "auth.json 不存在"}`, 401, CODES.signInRequired)
  return exchangeAuthDocument(document, { fetchImpl, source })
}

/**
 * 手动粘贴客户端 Token 导入：magpie 跑在云端 / Docker 时读不到本机 auth.json，走这条。
 * token 可以是 access_token 本身（eyJ… JWT），也可以是整份 auth.json 内容；
 * 单独粘贴的 refreshToken 优先于 JSON 里的 refresh_token。换取结果与本机导入完全一致。
 *
 * deviceKey 可选：云端没有本机设备凭据，把 `scripts/export-device-key.mjs` 导出的
 * croli-device.key 内容（PKCS#8 base64 或 PEM）一并粘贴，存进账号 metadata 随凭证保存，
 * 之后每次请求用它签名，无需在云端设环境变量或装官方客户端。本机已装客户端可留空。
 */
export async function importPastedKey({ token, refreshToken, deviceKey, fetchImpl = fetch } = {}) {
  const raw = String(token ?? "").trim().replace(/^bearer\s+/i, "")
  if (!raw) throw fail("没有粘贴客户端 Token：请复制本机 Croli 客户端 auth.json 里的 access_token", 401, CODES.signInRequired)
  // 设备私钥在换 Key 之前先本地校验：无效就立刻报清楚，不浪费一次 relay 往返。
  let deviceKeyB64 = ""
  if (String(deviceKey ?? "").trim()) {
    let identity = null
    try { identity = deviceIdentityFromText(deviceKey) } catch { identity = null }
    if (!identity) throw fail("设备私钥无效：请粘贴 croli-device.key 的内容（PKCS#8 base64 或 PEM）", 401, CODES.signInRequired)
    deviceKeyB64 = identity.pkcs8
  }
  let document
  if (raw.startsWith("{")) {
    try {
      document = JSON.parse(raw)
    } catch {
      throw fail("粘贴的内容像 auth.json 但不是有效 JSON；也可以只粘贴 access_token", 401, CODES.signInRequired)
    }
    if (!document || typeof document !== "object" || Array.isArray(document)) {
      throw fail("粘贴的 auth.json 形状无效", 401, CODES.signInRequired)
    }
  } else {
    document = { access_token: raw.replace(/\s+/g, "") }
  }
  const extraRefresh = cleanSecret(refreshToken)
  if (extraRefresh) document = { ...document, refresh_token: extraRefresh }
  const result = await exchangeAuthDocument(document, { fetchImpl, source: "pasted-client-token" })
  if (deviceKeyB64) result.metadata = { ...result.metadata, croliDeviceKey: deviceKeyB64 }
  return result
}

export async function fetchCredits(auth, { fetchImpl = fetch, now = Date.now } = {}) {
  const metadata = auth?.metadata && typeof auth.metadata === "object" ? auth.metadata : {}
  const jwt = cleanSecret(metadata.croliAccessToken)
  if (!jwt) throw fail("API Key 模式不读取客户端额度；模型调用不受影响", 400, CODES.invalidRequest)
  const expiresAt = Date.parse(metadata.croliExpiresAt || "")
  if (Number.isFinite(expiresAt) && expiresAt <= now()) {
    throw fail("额度查询会话已过期；保存的 API Key 仍可继续调用", 401, CODES.sessionExpired)
  }
  const data = await fetchJson(CREDITS_BALANCE, { key: jwt, fetchImpl })
  const balance = Number(data.balance)
  if (!Number.isFinite(balance)) throw fail("额度接口缺少有效 balance", 502, CODES.upstreamError)
  const trial = data.trial && typeof data.trial === "object" ? data.trial : null
  return {
    balance,
    trial: trial?.active === true ? {
      dailyLimit: Number(trial.dailyLimitCredits),
      used: Number(trial.usedCredits),
      remaining: Number(trial.remainingCredits),
      nextResetAt: trial.nextResetAt,
      endsAt: trial.endsAt,
    } : null,
  }
}

function gatewayUrl(input) {
  const raw = typeof input === "string" ? input : input instanceof URL ? input.toString() : input?.url || ""
  const url = new URL(raw)
  const base = new URL(BASE)
  if (url.origin !== base.origin || !url.pathname.startsWith(`${base.pathname}/`)) {
    throw fail("拒绝向非 Croli 网关地址转发 API Key", 400, CODES.invalidRequest)
  }
  return url.toString()
}

/** 只改鉴权、模型前缀和 stream usage；messages/system/tools 保持原样。 */
export async function forwardRequest(input, init, auth, { fetchImpl = fetch, includeUsage = true, deviceIdentity, retry = {} } = {}) {
  let key
  let url
  try {
    key = assertKey(auth)
    url = gatewayUrl(input)
  } catch (error) {
    return errorResponse(error.message, error.status || 400, error.code || CODES.invalidRequest)
  }

  const request = input instanceof Request ? input : null
  const incoming = new Headers(init?.headers ?? request?.headers ?? {})
  const headers = { authorization: `Bearer ${key}`, "user-agent": OFFICIAL_UA }
  for (const [name, value] of incoming) {
    const lower = name.toLowerCase()
    if (["authorization", "x-api-key", "x-goog-api-key", "host", "content-length", "content-encoding", "user-agent"].includes(lower)) continue
    // 设备头只能由本机私钥重签；透传旧值会变成 missing_signature / bad_signature。
    if (lower.startsWith("x-croli-device-") || lower === "x-croli-timestamp" || lower === "x-croli-nonce" || lower === "x-croli-signature") continue
    headers[name] = value
  }
  if (!Object.keys(headers).some((name) => name.toLowerCase() === "content-type")) headers["content-type"] = "application/json"

  let body = init?.body
  if (body === undefined && request) body = await request.clone().text()
  if (typeof body === "string") {
    body = rewriteJsonBody(body, [stripModelPrefix(PROVIDER), ...(includeUsage ? [ensureStreamUsage] : [])])
  }

  const method = init?.method ?? request?.method ?? "POST"
  try {
    // deviceIdentity 只给测试注入固定密钥用；生产路径优先用账号粘贴的设备私钥，
    // 没有才回退 env / 本机凭据管理器（云端粘贴登录就靠账号里那把）。
    Object.assign(headers, deviceSignHeaders({ sk: key, method, url, body: body ?? null, identity: resolveSignIdentity(auth, deviceIdentity) }))
  } catch (error) {
    return errorResponse(error?.message ?? String(error), 400, CODES.invalidRequest)
  }

  // 免费池到 Cloudflare 的线路时通时断，上游渠道也会间歇 502/503/504（见 CORE_MODEL_IDS 注释里
  // grok-4.6 的 "No available channel"）。连接被掐断、或拿到这三种状态时，换一条新连接重试；
  // 200/SSE 一旦拿到就原样返回，绝不读流。用户取消或总超时触发后不再重试。
  const { attempts = 3, backoffMs = 1000 } = retry
  const signal = init?.signal ?? request?.signal ?? AbortSignal.timeout(300_000)
  let lastError
  for (let attempt = 0; attempt < attempts; attempt++) {
    if (signal.aborted) break
    let response
    try {
      response = await fetchImpl(url, { method, headers, body, signal, redirect: "error" })
    } catch (error) {
      lastError = error
      if (signal.aborted || attempt === attempts - 1) break
      await new Promise((resolve) => setTimeout(resolve, backoffMs * (attempt + 1)))
      continue
    }
    // 502/503/504 是上游/线路暂时不可用：错误体很小，先取消释放连接，再换新连接重试。
    if (RETRIABLE_STATUS.has(response.status) && attempt < attempts - 1 && !signal.aborted) {
      try { await response.body?.cancel() } catch { /* 取消错误体失败不影响重试 */ }
      await new Promise((resolve) => setTimeout(resolve, backoffMs * (attempt + 1)))
      continue
    }
    // 200/SSE 原样返回；最后一次仍是 502/503/504 时也原样返回（未取消，body 可读）。
    return rewriteRefusal(response)
  }
  const timeout = lastError?.name === "TimeoutError" || lastError?.name === "AbortError"
  return errorResponse(
    `Croli 网关${timeout ? "超时" : "网络错误"}：${lastError?.message ?? lastError}`,
    timeout ? 504 : 503,
    timeout ? CODES.upstreamTimeout : CODES.upstreamUnavailable,
  )
}
