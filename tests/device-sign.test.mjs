// 设备签名的语义测试：不依赖本机凭据，CI（Linux）也能跑。
import test from "node:test"
import assert from "node:assert/strict"
import { createHash, generateKeyPairSync, verify } from "node:crypto"
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

import { deviceIdOf, deviceSignHeaders, loadDeviceIdentity, readCredentialFromWindows, resetDeviceIdentityCache } from "../src/device-sign.mjs"

const sha256hex = (data) => createHash("sha256").update(data).digest("hex")

function makeIdentity() {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" })
  return { key: privateKey, publicKey, deviceId: deviceIdOf(publicKey) }
}

test("device_id 是未压缩公钥（0x04‖X‖Y）的 sha256 hex", () => {
  const identity = makeIdentity()
  const jwk = identity.publicKey.export({ format: "jwk" })
  const raw = Buffer.concat([
    Buffer.from("04", "hex"),
    Buffer.from(jwk.x, "base64url"),
    Buffer.from(jwk.y, "base64url"),
  ])
  assert.equal(identity.deviceId, sha256hex(raw))
  assert.match(identity.deviceId, /^[0-9a-f]{64}$/)
})

test("签名串是六行 canonical：方法/path/时间戳/nonce/body 摘要/csk 摘要", () => {
  const identity = makeIdentity()
  const fixedNow = 1_700_000_000_000
  const fixedNonce = "0123456789abcdef0123456789abcdef"
  const body = JSON.stringify({ model: "m", messages: [] })
  const headers = deviceSignHeaders({
    sk: "csk_test",
    method: "post",
    url: "https://ds.croli.net/v1/chat/completions?ignored=1",
    body,
    identity,
    now: () => fixedNow,
    nonce: () => fixedNonce,
  })

  const canonical = [
    "POST",
    "/v1/chat/completions",
    "1700000000",
    fixedNonce,
    sha256hex(Buffer.from(body, "utf8")),
    sha256hex(Buffer.from("csk_test", "utf8")),
  ].join("\n")

  assert.equal(headers["x-croli-device-id"], identity.deviceId)
  assert.equal(headers["x-croli-timestamp"], "1700000000")
  assert.equal(headers["x-croli-nonce"], fixedNonce)
  assert.equal(
    verify("sha256", Buffer.from(canonical, "utf8"), identity.publicKey, Buffer.from(headers["x-croli-signature"], "base64url")),
    true,
    "签名必须能被对应公钥验证通过",
  )
})

test("GET 请求把 body 当空字节签", () => {
  const identity = makeIdentity()
  const headers = deviceSignHeaders({
    sk: "csk_test",
    method: "get",
    url: "https://ds.croli.net/v1/models",
    identity,
    now: () => 1_700_000_000_000,
    nonce: () => "0123456789abcdef0123456789abcdef",
  })
  const canonical = [
    "GET",
    "/v1/models",
    "1700000000",
    "0123456789abcdef0123456789abcdef",
    sha256hex(Buffer.alloc(0)),
    sha256hex(Buffer.from("csk_test", "utf8")),
  ].join("\n")
  assert.equal(
    verify("sha256", Buffer.from(canonical, "utf8"), identity.publicKey, Buffer.from(headers["x-croli-signature"], "base64url")),
    true,
  )
})

test("没有凭据时抛出可读错误，不伪造签名", () => {
  assert.throws(
    () => deviceSignHeaders({ sk: "csk_test", method: "GET", url: "https://ds.croli.net/v1/models", identity: null }),
    /设备凭据/,
  )
})

test("缺少网关 Key 时抛错", () => {
  const identity = makeIdentity()
  assert.throws(
    () => deviceSignHeaders({ sk: "", method: "GET", url: "https://ds.croli.net/v1/models", identity }),
    /网关 Key/,
  )
})
test("设备身份只在进程内缓存，不往磁盘写私钥", () => {
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" })
  const pkcs8 = privateKey.export({ format: "der", type: "pkcs8" }).toString("base64")
  const home = mkdtempSync(join(tmpdir(), "croli-device-"))
  try {
    resetDeviceIdentityCache()
    // platform 必须显式注入：这条用例验的是「读到私钥之后怎么用」，
    // 而读凭据本身是 Windows 专有 —— 不注入的话 Linux runner 会直接返回 null。
    const identity = loadDeviceIdentity({
      exec: () => pkcs8,
      platform: "win32",
      env: { ...process.env, USERPROFILE: home, HOME: home, CROLI_DEVICE_KEY_DISABLE: "0" },
    })
    assert.equal(identity.deviceId, deviceIdOf(identity.publicKey))
    // 用户目录必须仍然是空的：私钥不能以任何形式落盘。
    assert.deepEqual(readdirSync(home), [])
    // 第二次调用命中进程内缓存，不再握手。
    let calls = 0
    loadDeviceIdentity({ exec: () => { calls += 1; return pkcs8 }, platform: "win32", env: { ...process.env, CROLI_DEVICE_KEY_DISABLE: "0" } })
    assert.equal(calls, 0)
  } finally {
    resetDeviceIdentityCache()
    rmSync(home, { recursive: true, force: true })
  }
})

test("非 Windows 平台不尝试读凭据，返回 null 而不是抛错", () => {
  resetDeviceIdentityCache()
  const identity = loadDeviceIdentity({
    exec: () => { throw new Error("非 Windows 不应该执行 PowerShell") },
    platform: "linux",
    env: { ...process.env, CROLI_DEVICE_KEY_DISABLE: "0" },
  })
  assert.equal(identity, null)
})

test("PATH 被宿主净化：先走 SystemRoot 绝对路径，裸名 ENOENT 时回退", () => {
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" })
  const pkcs8 = privateKey.export({ format: "der", type: "pkcs8" }).toString("base64")
  const enoent = () => { const e = new Error("spawn ENOENT"); e.code = "ENOENT"; return e }
  // 净化 PATH：裸名 powershell.exe 解析不到，绝对路径能读 —— 不能因此误报「未找到设备凭据」。
  const seen = []
  const value = readCredentialFromWindows({
    platform: "win32",
    env: { SystemRoot: "C:\\Windows", PATH: "C:\\Windows\\System32" },
    exec: (exe) => { seen.push(exe); if (exe === "powershell.exe") throw enoent(); return pkcs8 },
  })
  assert.equal(value, pkcs8)
  assert.equal(seen[0], "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe")
  // 绝对路径也 ENOENT（非常规安装）时回退裸名。
  const fallback = readCredentialFromWindows({
    platform: "win32",
    env: { SystemRoot: "C:\\Windows" },
    exec: (exe) => { if (exe !== "powershell.exe") throw enoent(); return pkcs8 },
  })
  assert.equal(fallback, pkcs8)
})

test("沙箱 %TEMP% 不可写：子进程 TEMP/TMP 回退到宿主 plugin-work，Add-Type 仍能编译", () => {
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" })
  const pkcs8 = privateKey.export({ format: "der", type: "pkcs8" }).toString("base64")
  const sandbox = mkdtempSync(join(tmpdir(), "croli-sandbox-"))
  const prevCwd = process.cwd()
  const blocker = join(sandbox, "not-a-dir")
  writeFileSync(blocker, "x") // TEMP 指向一个文件 → mkdir 失败 → 模拟沙箱里不可写的 %TEMP%
  try {
    process.chdir(sandbox) // 宿主 cwd → plugin-work 回退候选落在隔离目录里
    let childEnv = null
    const value = readCredentialFromWindows({
      platform: "win32",
      env: { SystemRoot: process.env.SystemRoot, TEMP: blocker, TMP: blocker, USERPROFILE: sandbox },
      exec: (exe, args, opts) => { childEnv = opts.env; return pkcs8 },
    })
    assert.equal(value, pkcs8)
    assert.equal(childEnv.TEMP, join(sandbox, "plugin-work"))
    assert.equal(childEnv.TMP, join(sandbox, "plugin-work"))
  } finally {
    process.chdir(prevCwd)
    rmSync(sandbox, { recursive: true, force: true })
  }
})
