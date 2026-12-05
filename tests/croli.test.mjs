import test from "node:test"
import assert from "node:assert/strict"
import { mkdtemp, writeFile, rm } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"

import { CroliAuthPlugin } from "../index.mjs"
import { createHash, generateKeyPairSync, verify } from "node:crypto"
import { OFFICIAL_UA, CODES } from "../src/http.mjs"

// 测试用的固定设备身份：CI 是 Linux，读不到 Windows 凭据，必须注入。
const TEST_IDENTITY = (() => {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" })
  const jwk = publicKey.export({ format: "jwk" })
  const raw = Buffer.concat([Buffer.from("04", "hex"), Buffer.from(jwk.x, "base64url"), Buffer.from(jwk.y, "base64url")])
  return { key: privateKey, publicKey, deviceId: createHash("sha256").update(raw).digest("hex") }
})()
import {
  BASE,
  RELAY_SEARCH,
  CREDITS_BALANCE,
  MODEL_SPECS,
  forwardRequest,
  fetchLiveModels,
  exchangeRelayKey,
  importDesktopKey,
  importPastedKey,
  fetchCredits,
} from "../src/croli.mjs"

const auth = { type: "api", key: "csk_test" }
const json = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json" } })
const fakeJwt = (payload = {}) => [
  Buffer.from(JSON.stringify({ alg: "none" })).toString("base64url"),
  Buffer.from(JSON.stringify(payload)).toString("base64url"),
  "signature",
].join(".")

test("直通只改模型前缀与 stream usage，消息和工具 schema 原样保留", async () => {
  const originalMessages = [
    { role: "system", content: "CALLER SYSTEM PROMPT — KEEP BYTE FOR BYTE" },
    { role: "user", content: "只回复 OK" },
  ]
  const originalTools = [{ type: "function", function: { name: "strict_tool", parameters: { type: "object", additionalProperties: false } } }]
  const raw = JSON.stringify({ model: "croli/gpt-6-luna", messages: originalMessages, tools: originalTools, stream: true })
  let captured
  const upstream = new Response("data: [DONE]\n\n", { status: 200, headers: { "content-type": "text/event-stream" } })
  const result = await forwardRequest(`${BASE}/chat/completions`, { method: "POST", body: raw, headers: { "x-custom": "kept" } }, auth, {
    deviceIdentity: TEST_IDENTITY,
    fetchImpl: async (url, init) => {
      captured = { url, init }
      return upstream
    },
  })
  assert.equal(result, upstream, "200/SSE 必须返回同一 Response，不能读流")
  assert.equal(captured.url, `${BASE}/chat/completions`)
  assert.equal(captured.init.headers.authorization, "Bearer csk_test")
  assert.equal(captured.init.headers["user-agent"], OFFICIAL_UA)
  assert.equal(captured.init.headers["x-custom"], "kept")
  assert.equal(captured.init.headers["x-croli-session"], undefined)
  const sent = JSON.parse(captured.init.body)
  assert.equal(sent.model, "gpt-6-luna")
  assert.deepEqual(sent.messages, originalMessages)
  assert.deepEqual(sent.tools, originalTools)
  assert.deepEqual(sent.stream_options, { include_usage: true })
  assert.equal(sent.system, undefined)
  assert.equal(sent.instructions, undefined)
  assert.equal(sent.prompt, undefined)
})

test("关闭 usage 或非流式时不添加 stream_options", async () => {
  for (const [includeUsage, stream] of [[false, true], [true, false]]) {
    let body
    await forwardRequest(`${BASE}/chat/completions`, { method: "POST", body: JSON.stringify({ model: "grok-4.6", messages: [], stream }) }, auth, {
    deviceIdentity: TEST_IDENTITY,
      includeUsage,
      fetchImpl: async (_url, init) => {
        body = JSON.parse(init.body)
        return json({ choices: [] })
      },
    })
    assert.equal(body.stream_options, undefined)
  }
})

test("外部 URL 不会偷走 API Key", async () => {
  let called = false
  const response = await forwardRequest("https://attacker.invalid/v1/chat/completions", { body: "{}" }, auth, {
    deviceIdentity: TEST_IDENTITY,
    fetchImpl: async () => { called = true; return json({}) },
  })
  assert.equal(called, false)
  assert.equal(response.status, 400)
  assert.equal((await response.json()).error.code, CODES.invalidRequest)
})

test("误贴 JWT 时返回清晰 401，不发给上游", async () => {
  let called = false
  const response = await forwardRequest(`${BASE}/chat/completions`, { body: "{}" }, { type: "api", key: fakeJwt({ sub: "user_test" }) }, {
    deviceIdentity: TEST_IDENTITY,
    fetchImpl: async () => { called = true; return json({}) },
  })
  assert.equal(called, false)
  assert.equal(response.status, 401)
  assert.match((await response.json()).error.message, /不是 Croli 登录 JWT/)
})

test("模型级 400 翻成 404，响应原文保留", async () => {
  const response = await forwardRequest(`${BASE}/chat/completions`, { body: "{}" }, auth, {
    deviceIdentity: TEST_IDENTITY,
    fetchImpl: async () => json({ error: { message: "Model not found" } }, 400),
  })
  assert.equal(response.status, 404)
  assert.equal(response.headers.get("x-magpie-vendor-status"), "400")
  assert.deepEqual(await response.json(), { error: { message: "Model not found" } })
})

test("网络错误与超时分流为 503 / 504", async () => {
  const timeout = await forwardRequest(`${BASE}/chat/completions`, { body: "{}" }, auth, {
    deviceIdentity: TEST_IDENTITY,
    retry: { attempts: 1 },
    fetchImpl: async () => { throw new DOMException("timed out", "TimeoutError") },
  })
  assert.equal(timeout.status, 504)
  assert.equal((await timeout.json()).error.code, CODES.upstreamTimeout)
  const network = await forwardRequest(`${BASE}/chat/completions`, { body: "{}" }, auth, {
    deviceIdentity: TEST_IDENTITY,
    retry: { attempts: 1 },
    fetchImpl: async () => { throw new TypeError("fetch failed") },
  })
  assert.equal(network.status, 503)
  assert.equal((await network.json()).error.code, CODES.upstreamUnavailable)
})

test("上游 502 间歇不可用：换新连接重试，拿到 200/SSE 原样返回", async () => {
  let calls = 0
  const sse = new Response("data: [DONE]\n\n", { status: 200, headers: { "content-type": "text/event-stream" } })
  const result = await forwardRequest(`${BASE}/chat/completions`, { method: "POST", body: JSON.stringify({ model: "gpt-6-luna", messages: [], stream: true }) }, auth, {
    deviceIdentity: TEST_IDENTITY,
    retry: { backoffMs: 0 },
    fetchImpl: async () => { calls++; return calls === 1 ? json({ error: "upstream" }, 502) : sse },
  })
  assert.equal(calls, 2)
  assert.equal(result, sse, "重试后拿到的 200/SSE 必须是同一 Response，不读流")
})

test("上游持续 502：重试耗尽后原样返回最后一次 502，body 仍可读", async () => {
  let calls = 0
  const result = await forwardRequest(`${BASE}/chat/completions`, { body: "{}" }, auth, {
    deviceIdentity: TEST_IDENTITY,
    retry: { backoffMs: 0 },
    fetchImpl: async () => { calls++; return json({ error: { message: "No available channel" } }, 502) },
  })
  assert.equal(calls, 3)
  assert.equal(result.status, 502)
  assert.deepEqual(await result.json(), { error: { message: "No available channel" } })
})

test("连接被掐断后重试：第二次拿到 200 即返回", async () => {
  let calls = 0
  const sse = new Response("data: [DONE]\n\n", { status: 200, headers: { "content-type": "text/event-stream" } })
  const result = await forwardRequest(`${BASE}/chat/completions`, { body: "{}" }, auth, {
    deviceIdentity: TEST_IDENTITY,
    retry: { backoffMs: 0 },
    fetchImpl: async () => { calls++; if (calls === 1) throw new TypeError("The socket connection was closed unexpectedly"); return sse },
  })
  assert.equal(calls, 2)
  assert.equal(result, sse)
})

test("401/400 业务错误不重试，只发一次", async () => {
  for (const status of [401, 400]) {
    let calls = 0
    const result = await forwardRequest(`${BASE}/chat/completions`, { body: "{}" }, auth, {
      deviceIdentity: TEST_IDENTITY,
      retry: { backoffMs: 0 },
      fetchImpl: async () => { calls++; return json({ error: { message: "x" } }, status) },
    })
    assert.equal(calls, 1)
    assert.equal(result.status, status)
  }
})

test("用户取消后不再重试", async () => {
  let calls = 0
  const ac = new AbortController()
  const result = await forwardRequest(`${BASE}/chat/completions`, { body: "{}", signal: ac.signal }, auth, {
    deviceIdentity: TEST_IDENTITY,
    retry: { backoffMs: 0 },
    fetchImpl: async () => { calls++; ac.abort(); throw new TypeError("fetch failed") },
  })
  assert.equal(calls, 1)
  assert.equal(result.status, 503)
})

test("live 目录只保留四个目标模型，不把隐藏模型带进来", async () => {
  const rows = [...MODEL_SPECS.map((spec) => ({ id: spec.id })), { id: "claude-fable-5-2" }]
  const models = await fetchLiveModels(auth, {
    deviceIdentity: TEST_IDENTITY,
    fetchImpl: async (url, init) => {
      assert.equal(url, `${BASE}/models`)
      assert.equal(init.headers.authorization, "Bearer csk_test")
      assert.equal(init.headers["user-agent"], OFFICIAL_UA)
      assert.equal(init.headers["x-croli-device-id"], TEST_IDENTITY.deviceId)
      assert.match(init.headers["x-croli-signature"], /^[A-Za-z0-9_-]+$/)
      return json({ data: rows })
    },
  })
  assert.deepEqual(models.map((model) => model.id), MODEL_SPECS.map((spec) => spec.id))
})

test("live 缺少目标模型时不从静态表补回", async () => {
  const models = await fetchLiveModels(auth, { deviceIdentity: TEST_IDENTITY, fetchImpl: async () => json({ data: [{ id: "grok-4.6" }] }) })
  assert.deepEqual(models.map((model) => model.id), ["grok-4.6"])
})

test("relay 选择覆盖核心模型的网关 Key", async () => {
  const result = await exchangeRelayKey(fakeJwt({ sub: "user_test" }), {
    fetchImpl: async (url) => {
      assert.equal(url, RELAY_SEARCH)
      return json({ resources: [
        { url: BASE, sk: "csk_one", models: ["grok-4.6"] },
        { url: BASE, sk: "csk_four", models: MODEL_SPECS.map((spec) => spec.id) },
      ] })
    },
  })
  assert.equal(result.key, "csk_four")
  assert.equal(result.matchedModels, MODEL_SPECS.length)
  await assert.rejects(() => exchangeRelayKey(fakeJwt(), {
    fetchImpl: async () => json({ resources: [{ url: "https://other.invalid/v1", sk: "csk_bad", models: ["grok-4.6"] }] }),
  }), /没有可用的 Croli 网关 Key/)
  await assert.rejects(() => exchangeRelayKey(fakeJwt(), {
    fetchImpl: async () => json({ resources: [{ url: BASE, sk: "csk_partial", models: ["grok-4.6"] }] }),
  }), /没有可用的 Croli 网关 Key/)
})

test("换取 Key 遇超时自动重试，新连接成功后照常返回", async () => {
  let calls = 0
  const result = await exchangeRelayKey(fakeJwt({ sub: "user_retry" }), {
    fetchImpl: async () => {
      calls++
      if (calls === 1) throw new DOMException("The operation timed out.", "TimeoutError")
      return json({ resources: [{ url: BASE, sk: "csk_retry", models: MODEL_SPECS.map((spec) => spec.id) }] })
    },
  })
  assert.equal(result.key, "csk_retry")
  assert.equal(calls, 2)
})

test("换取 Key 连续超时最多试 3 次后报 504", async () => {
  let calls = 0
  await assert.rejects(() => exchangeRelayKey(fakeJwt(), {
    fetchImpl: async () => { calls++; throw new DOMException("The operation timed out.", "TimeoutError") },
  }), (error) => error.status === 504)
  assert.equal(calls, 3)
})

test("换取 Key 的业务错误不重试", async () => {
  let calls = 0
  await assert.rejects(() => exchangeRelayKey(fakeJwt(), {
    fetchImpl: async () => { calls++; return json({ error: "unauthenticated" }, 401) },
  }), (error) => error.status === 401)
  assert.equal(calls, 1)
})

test("一次性导入只依赖临时 auth 文件，返回独立 Key 与账号 metadata", async () => {
  const dir = await mkdtemp(join(tmpdir(), "magpie-croli-test-"))
  try {
    const file = join(dir, "auth.json")
    const token = fakeJwt({ sub: "user_test", exp: 2_000_000_000 })
    await writeFile(file, JSON.stringify({ access_token: token, expires_at: 2_000_000_000 }))
    const result = await importDesktopKey({ authFile: file, fetchImpl: async () => json({ resources: [{ url: BASE, sk: "csk_imported", models: MODEL_SPECS.map((spec) => spec.id) }] }) })
    assert.equal(result.key, "csk_imported")
    assert.equal(result.uid, "user_test")
    assert.equal(result.metadata.croliAccessToken, token)
    assert.equal(result.metadata.croliExpiresAt, new Date(2_000_000_000_000).toISOString())
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("手动粘贴 access_token 换取独立 Key，形状与本机导入一致", async () => {
  const token = fakeJwt({ sub: "user_pasted", exp: 2_000_000_000 })
  const result = await importPastedKey({
    token,
    refreshToken: "refresh_pasted",
    fetchImpl: async (url) => {
      assert.equal(url, RELAY_SEARCH)
      return json({ resources: [{ url: BASE, sk: "csk_pasted", models: MODEL_SPECS.map((spec) => spec.id) }] })
    },
  })
  assert.equal(result.key, "csk_pasted")
  assert.equal(result.uid, "user_pasted")
  assert.equal(result.refreshToken, "refresh_pasted")
  assert.equal(result.expiresAt, 2_000_000_000_000)
  assert.equal(result.metadata.croliAccessToken, token)
  assert.equal(result.source, "pasted-client-token")
})

test("手动粘贴整份 auth.json 也能导入，单独粘贴的 refresh_token 优先", async () => {
  const token = fakeJwt({ sub: "user_json", exp: 2_000_000_000 })
  const document = JSON.stringify({ access_token: token, refresh_token: "refresh_in_json", expires_at: 2_000_000_000 })
  const result = await importPastedKey({
    token: `Bearer ${document}`,
    refreshToken: "refresh_override",
    fetchImpl: async () => json({ resources: [{ url: BASE, sk: "csk_json", models: MODEL_SPECS.map((spec) => spec.id) }] }),
  })
  assert.equal(result.key, "csk_json")
  assert.equal(result.uid, "user_json")
  assert.equal(result.refreshToken, "refresh_override")
  assert.equal(result.expiresAt, 2_000_000_000_000)
})

test("空粘贴与坏 JSON 都给出清晰错误，不发请求", async () => {
  let called = false
  const fetchImpl = async () => { called = true; return json({}) }
  await assert.rejects(() => importPastedKey({ token: "", fetchImpl }), /没有粘贴客户端 Token/)
  await assert.rejects(() => importPastedKey({ token: "{broken", fetchImpl }), /不是有效 JSON/)
  await assert.rejects(() => importPastedKey({ token: "not-a-jwt", fetchImpl }), /没有有效 access_token/)
  assert.equal(called, false)
})

// 云端粘贴登录：设备私钥随账号 metadata 保存，转发/目录都用它签名，不依赖本机凭据或 env。
const deviceIdOfKey = (publicKey) => {
  const jwk = publicKey.export({ format: "jwk" })
  return createHash("sha256").update(Buffer.concat([Buffer.from("04", "hex"), Buffer.from(jwk.x, "base64url"), Buffer.from(jwk.y, "base64url")])).digest("hex")
}

test("粘贴设备私钥随账号保存，转发用它签名（云端无需本机凭据）", async () => {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" })
  const pkcs8 = privateKey.export({ format: "der", type: "pkcs8" }).toString("base64")
  const token = fakeJwt({ sub: "user_cloud", exp: 2_000_000_000 })
  const imported = await importPastedKey({
    token,
    deviceKey: pkcs8,
    fetchImpl: async () => json({ resources: [{ url: BASE, sk: "csk_cloud", models: MODEL_SPECS.map((spec) => spec.id) }] }),
  })
  assert.equal(imported.metadata.croliDeviceKey, pkcs8)
  const account = { type: "oauth", access: imported.key, metadata: imported.metadata }
  let captured
  const body = JSON.stringify({ model: "gpt-6-luna", messages: [] })
  await forwardRequest(`${BASE}/chat/completions`, { method: "POST", body }, account, {
    fetchImpl: async (url, init) => {
      captured = { url, init }
      return new Response("data: [DONE]\n\n", { status: 200, headers: { "content-type": "text/event-stream" } })
    },
  })
  assert.equal(captured.init.headers["x-croli-device-id"], deviceIdOfKey(publicKey))
  const canonical = [
    "POST", "/v1/chat/completions",
    captured.init.headers["x-croli-timestamp"], captured.init.headers["x-croli-nonce"],
    createHash("sha256").update(captured.init.body).digest("hex"),
    createHash("sha256").update("csk_cloud").digest("hex"),
  ].join("\n")
  assert.equal(verify("sha256", Buffer.from(canonical), publicKey, Buffer.from(captured.init.headers["x-croli-signature"], "base64url")), true)
})

test("粘贴无效设备私钥立刻报错，不发 relay 请求", async () => {
  let called = false
  const fetchImpl = async () => { called = true; return json({}) }
  const token = fakeJwt({ sub: "user_badkey" })
  await assert.rejects(() => importPastedKey({ token, deviceKey: "这不是私钥", fetchImpl }), /设备私钥无效/)
  await assert.rejects(() => importPastedKey({ token, deviceKey: Buffer.from([0x30, 0x03, 0x01, 0x01, 0xff]).toString("base64"), fetchImpl }), /设备私钥无效/)
  assert.equal(called, false)
})

test("fetchLiveModels 用账号粘贴的设备私钥签名", async () => {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" })
  const pkcs8 = privateKey.export({ format: "der", type: "pkcs8" }).toString("base64")
  const account = { type: "oauth", access: "csk_models", metadata: { croliDeviceKey: pkcs8 } }
  let captured
  const live = await fetchLiveModels(account, {
    fetchImpl: async (url, init) => { captured = { url, init }; return json({ data: [{ id: "gpt-6-luna" }] }) },
  })
  assert.equal(captured.init.headers["x-croli-device-id"], deviceIdOfKey(publicKey))
  assert.deepEqual(live, [{ id: "gpt-6-luna", name: "GPT-6 Luna" }])
})

test("OAuth callback 用粘贴的客户端 Token 完成导入，之后保存的是网关 Key", async (t) => {
  t.mock.method(globalThis, "fetch", async () => json({ resources: [{ url: BASE, sk: "csk_callback", models: MODEL_SPECS.map((spec) => spec.id) }] }))
  const plugin = await CroliAuthPlugin()
  const method = plugin.auth.methods[0]
  assert.ok(method.prompts.length > 0, "入口必须有问题，宿主才会把 inputs 传进 authorize")
  const flow = await method.authorize({ clientToken: fakeJwt({ sub: "user_callback", exp: 2_000_000_000 }), clientRefreshToken: "refresh_callback" })
  assert.equal(flow.opened, true)
  const result = await flow.callback()
  assert.equal(result.type, "success")
  assert.equal(result.access, "csk_callback")
  assert.equal(result.expires, 2_000_000_000_000)
  assert.equal(result.refresh, "refresh_callback")
  assert.equal(result.uid, "user_callback")
})

test("粘贴导入失败时 callback 返回 failed，不抛异常", async () => {
  const plugin = await CroliAuthPlugin()
  const flow = await plugin.auth.methods[0].authorize({ clientToken: "" })
  const result = await flow.callback()
  assert.equal(result.type, "failed")
  assert.match(result.error, /没有粘贴客户端 Token/)
})

test("真实额度形状映射为今日窗口和余额窗口", async (t) => {
  const token = fakeJwt({ sub: "user_usage" })
  const creditsResponse = () => json({ balance: 4000, trial: { active: true, dailyLimitCredits: 2000, usedCredits: 500, remainingCredits: 1500, nextResetAt: "2026-11-21T00:00:00Z", endsAt: "2026-11-27T00:00:00Z" } })
  t.mock.method(globalThis, "fetch", async (url) => {
    assert.equal(url, CREDITS_BALANCE)
    return creditsResponse()
  })
  const value = await fetchCredits({ metadata: { croliAccessToken: token, croliExpiresAt: "2099-01-01T00:00:00Z" } }, {
    now: () => 1_700_000_000_000,
  })
  assert.equal(value.balance, 4000)
  assert.equal(value.trial.used, 500)
  const plugin = await CroliAuthPlugin({ magpie: { option: () => false } })
  const usage = await plugin.auth.usage(async () => ({ type: "oauth", access: "csk_usage", metadata: { croliAccessToken: token, croliExpiresAt: "2099-01-01T00:00:00Z" } }))
  assert.equal(usage.windows.length, 2)
  assert.equal(usage.windows[0].used, 25)
  assert.equal(usage.windows[1].balance, 4000)
})

test("过期额度会话不导致 API Key 被标记失效", async () => {
  await assert.rejects(() => fetchCredits({ metadata: { croliAccessToken: fakeJwt(), croliExpiresAt: "2000-01-01T00:00:00Z" } }), /模型调用不受影响|仍可继续调用/)
  const plugin = await CroliAuthPlugin({ magpie: { option: () => false } })
  const usage = await plugin.auth.usage(async () => ({ type: "oauth", access: "csk_expired_usage", metadata: { croliAccessToken: fakeJwt(), croliExpiresAt: "2000-01-01T00:00:00Z" } }))
  assert.match(usage.error, /模型调用不受影响/)
  assert.equal(usage.signIn, undefined)
})

test("provider.models 仅把网关 401 标成 Key 失效", async (t) => {
  const plugin = await CroliAuthPlugin({}, { deviceIdentity: TEST_IDENTITY })
  t.mock.method(globalThis, "fetch", async () => json({ error: { message: "unauthorized" } }, 401))
  await assert.rejects(() => plugin.provider.models({}, { auth }), (error) => error.signIn === "expired")
})

test("积分读取失败时仍保留邀请窗口，不改写到 user 字段", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "croli-usage-invite-test-"))
  try {
    const plugin = await CroliAuthPlugin({}, { inviteCacheDir: dir })
    t.mock.method(globalThis, "fetch", async (url) => {
      if (url === CREDITS_BALANCE) return json({ code: "rate_limited", message: "too many" }, 429)
      if (String(url).includes("/v1/invite/code")) return json({ inviteCode: "Degraded123", inviterRewardCredits: 2500, inviteeRewardCredits: 3000 })
      if (String(url).includes("/v1/invite/list")) return json({ completedCount: 0, totalRewardCredits: 0 })
      throw new Error(`unexpected ${url}`)
    })
    const token = fakeJwt({ sub: "user_degraded" })
    const usage = await plugin.auth.usage(async () => ({ type: "oauth", access: "csk_degraded_usage", metadata: { userId: "user_degraded", croliAccessToken: token, croliExpiresAt: "2099-01-01T00:00:00Z" } }))
    assert.match(usage.plan, /积分暂不可用/)
    assert.equal(usage.error, undefined)
    assert.equal(usage.user, undefined)
    assert.equal(usage.windows.length, 1)
    assert.equal(usage.windows[0].display, "https://www.croli.net/invite/?code=Degraded123")
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})
