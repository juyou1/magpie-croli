// src/device-sign.mjs —— Croli 免费模型的设备签名（0.0.18+ 起网关强制）
//
// 网关 ds.croli.net 在 `Authorization: Bearer csk_...` 之外还要求四个头：
//   x-croli-device-id / x-croli-timestamp / x-croli-nonce / x-croli-signature
// 缺一个回 403 `x-croli-device-auth: missing_signature`，签名串不对回 `bad_signature`。
//
// 设备身份来自 Croli 官方客户端在本机注册的 ECDSA P-256 私钥，存放在
// Windows 凭据管理器 `secret:free-device-key.croli`（UTF-16LE 的 PKCS#8 base64）。
// device_id = sha256(未压缩公钥点 0x04||X||Y) 的 hex，官方客户端本地接口
// `free_device_local_id` 返回的就是这个值。
//
// 签名串是六行、`\n` 连接、末尾不加换行：
//   <METHOD 大写>
//   <pathname，不含 query>
//   <timestamp，Unix 秒>
//   <nonce，16 字节随机数的 hex（32 字符）>
//   <sha256(请求体原始字节) 的 hex>
//   <sha256(csk_ 字符串) 的 hex>
// 签名 = base64url(DER 编码的 ECDSA P-256/SHA-256)。

import { createHash, createPrivateKey, createPublicKey, randomBytes, sign } from "node:crypto"
import { execFileSync } from "node:child_process"
import { mkdirSync, readFileSync, writeFileSync, unlinkSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

export const CREDENTIAL_TARGET = "secret:free-device-key.croli"

// 只在进程内缓存设备身份。
//
// 不做磁盘缓存：凭据管理器里的那一份受 DPAPI 保护，把它抄进
// `~/.cache/magpie/*.json` 等于给设备私钥留一份明文（Node 的 mode 位在 Windows
// 上只剩只读标志，挡不住同用户进程）。一次 PowerShell 握手 ≈0.9 秒，且只在
// 本进程第一次签名时发生，不值得用私钥落盘去换。

const POWERSHELL_READ = String.raw`
$ErrorActionPreference = "Stop"
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;
public class MagpieCredRead {
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
  public static extern bool CredRead(string target, int type, int flags, out IntPtr credential);
  [DllImport("advapi32.dll")]
  public static extern void CredFree(IntPtr cred);
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
  public struct CREDENTIAL {
    public int Flags; public int Type; public IntPtr TargetName; public IntPtr Comment;
    public long LastWritten; public int CredentialBlobSize; public IntPtr CredentialBlob;
    public int Persist; public int AttributeCount; public IntPtr Attributes;
    public IntPtr TargetAlias; public IntPtr UserName;
  }
  public static string Read(string target) {
    IntPtr p;
    if (!CredRead(target, 1, 0, out p)) return null;
    try {
      CREDENTIAL c = (CREDENTIAL)Marshal.PtrToStructure(p, typeof(CREDENTIAL));
      byte[] b = new byte[c.CredentialBlobSize];
      Marshal.Copy(c.CredentialBlob, b, 0, c.CredentialBlobSize);
      return Encoding.Unicode.GetString(b);
    } finally { CredFree(p); }
  }
}
"@
$value = [MagpieCredRead]::Read("${CREDENTIAL_TARGET}")
if ([string]::IsNullOrWhiteSpace($value)) { exit 3 }
[Console]::Out.Write($value)
`

/**
 * 从 Windows 凭据管理器读出 PKCS#8 base64（失败返回 null）。
 *
 * `platform` 可注入：读凭据本身是 Windows 专有（PowerShell + advapi32），
 * 但「读到之后怎么用」的路径（缓存、签名、缺凭据的出口）在 Linux 上也必须能测。
 * 不给 `exec` 时按真实平台判断；给了就按调用方指定的平台跑，测试因此不必依赖 runner 的系统。
 */
// 找一个当前进程真能写的临时目录。
//
// magpie 把插件子进程关进沙箱（LingxiSandboxUsers），%TEMP% 不可写：Add-Type 编译
// C# 时往 %TEMP% 落 .tmp 被拒（UnauthorizedAccessException）→ 脚本中止 → 误报「未找到设备凭据」。
// 宿主允许子进程写自己的 plugin-work（宿主 cwd 下，MCP 子进程也往那存文件），把 TEMP/TMP 指过去即可。
// 正常环境 %TEMP% 可写，原样返回，不产生任何副作用。
function writableTempDir(env) {
  const home = env?.USERPROFILE || env?.HOME || ""
  const candidates = [
    env?.TEMP || env?.TMP || tmpdir(),
    join(process.cwd(), "plugin-work"),
    home ? join(home, ".config", "magpie", "plugin-work") : "",
  ]
  for (const dir of candidates) {
    if (!dir) continue
    try {
      mkdirSync(dir, { recursive: true })
      const probe = join(dir, `.croli-tmp-probe-${process.pid}-${randomBytes(4).toString("hex")}`)
      writeFileSync(probe, "")
      unlinkSync(probe)
      return dir
    } catch { /* 这个目录不可写，试下一个 */ }
  }
  return undefined
}

export function readCredentialFromWindows({ exec = execFileSync, env = process.env, platform = process.platform } = {}) {
  if (platform !== "win32") return null
  const script = POWERSHELL_READ.replace("${CREDENTIAL_TARGET}", CREDENTIAL_TARGET)
  // 宿主可能给插件净化过的 PATH，裸名 powershell.exe 解析不到 → ENOENT；先用 SystemRoot 绝对路径，再退回裸名。
  const root = env?.SystemRoot || env?.SYSTEMROOT || "C:\\Windows"
  const candidates = [`${root}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`, "powershell.exe"]
  // 沙箱里 %TEMP% 不可写会让 Add-Type 编译失败；把子进程 TEMP/TMP 指到可写目录。
  const tempDir = writableTempDir(env)
  const childEnv = tempDir ? { ...env, TEMP: tempDir, TMP: tempDir } : env
  for (const exe of candidates) {
    try {
      const out = exec(exe, ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script], {
        encoding: "utf8",
        timeout: 20_000,
        windowsHide: true,
        env: childEnv,
      })
      const value = String(out || "").trim()
      return value.startsWith("M") ? value : null
    } catch (error) {
      // 只有「解释器没找到」才换下一个候选；凭据真缺失/其它错误直接返回 null。
      if (error?.code !== "ENOENT") return null
    }
  }
  return null
}

function sha256hex(data) {
  return createHash("sha256").update(data).digest("hex")
}

/** 未压缩公钥点（0x04||X||Y）的 SHA-256 hex。 */
export function deviceIdOf(publicKey) {
  const jwk = publicKey.export({ format: "jwk" })
  const raw = Buffer.concat([
    Buffer.from("04", "hex"),
    Buffer.from(jwk.x, "base64url"),
    Buffer.from(jwk.y, "base64url"),
  ])
  return sha256hex(raw)
}

function identityFromPkcs8(b64) {
  const key = createPrivateKey({ key: Buffer.from(b64, "base64"), format: "der", type: "pkcs8" })
  const publicKey = createPublicKey(key)
  return { key, publicKey, pkcs8: b64, deviceId: deviceIdOf(publicKey) }
}

let memo = null

/**
 * 读取本机设备身份。进程内缓存一次，之后直接用。
 *
 * @param {{ exec?: Function, env?: object, platform?: string, refresh?: boolean }} [options]
 * @returns {{ key: import("node:crypto").KeyObject, publicKey: import("node:crypto").KeyObject, deviceId: string, pkcs8: string } | null}
 */
// 把显式提供的设备私钥归一成 PKCS#8 base64：接受裸 base64（含 base64url）或 PEM。
// 不合法返回空串，让调用方回退本机凭据。
function normalizePkcs8(text) {
  let s = String(text ?? "").trim()
  if (!s) return ""
  if (s.includes("-----BEGIN")) {
    s = s.replace(/-----BEGIN [^-]+-----/g, "").replace(/-----END [^-]+-----/g, "")
  }
  s = s.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/")
  // PKCS#8 DER 的 base64 以 M 开头（0x30 SEQUENCE）。
  if (!s.startsWith("M") || !/^[A-Za-z0-9+/=]+$/.test(s)) return ""
  return s
}

// 云端 / Docker / 非 Windows 没有本机凭据管理器，读不到 secret:free-device-key.croli。
// 允许把本机导出的设备私钥显式带过去：CROLI_DEVICE_KEY_PKCS8 直接给 base64/PEM，
// 或 CROLI_DEVICE_KEY_FILE 指向含同样内容的文件。私钥仍只在进程内缓存，不落盘。
function readPortableDeviceKey(env) {
  const inline = normalizePkcs8(env?.CROLI_DEVICE_KEY_PKCS8)
  if (inline) return inline
  const file = String(env?.CROLI_DEVICE_KEY_FILE ?? "").trim()
  if (file) {
    try {
      const fromFile = normalizePkcs8(readFileSync(file, "utf8"))
      if (fromFile) return fromFile
    } catch { /* 文件读不到，回退本机凭据 */ }
  }
  return null
}

// 登录时粘贴的设备私钥（存在账号 metadata.croliDeviceKey）按内容缓存身份，
// 避免每次请求都重新解析 PKCS#8。键是归一后的 base64，账号数量有限，不会无界增长。
const identityByText = new Map()

/**
 * 把一段设备私钥文本（PKCS#8 base64 / base64url / PEM）解析成设备身份。
 * 格式不合法返回 null；格式像但解析失败抛 croli_device_key_invalid。
 * 供登录粘贴与按账号签名用；与本机凭据的 loadDeviceIdentity 互不影响。
 */
export function deviceIdentityFromText(text) {
  const b64 = normalizePkcs8(text)
  if (!b64) return null
  const cached = identityByText.get(b64)
  if (cached) return cached
  let identity
  try {
    identity = identityFromPkcs8(b64)
  } catch {
    const error = new Error("设备私钥无效（需 PKCS#8 base64 或 PEM）")
    error.code = "croli_device_key_invalid"
    throw error
  }
  identityByText.set(b64, identity)
  return identity
}

export function loadDeviceIdentity({ exec, env = process.env, platform = process.platform, refresh = false } = {}) {
  // 测试/CI 用：显式关掉本机凭据，验证「没有设备私钥」的机器也能跑全部用例。
  if (env?.CROLI_DEVICE_KEY_DISABLE === "1") return null
  if (!refresh && memo) return memo
  // 显式提供的私钥优先（云端就靠它）；都没给才读本机 Windows 凭据。
  const portable = readPortableDeviceKey(env)
  const b64 = portable ?? readCredentialFromWindows({ exec, env, platform })
  if (!b64) return null
  let identity
  try {
    identity = identityFromPkcs8(b64)
  } catch {
    // 显式给的私钥解析失败：报清楚，别误报「未找到凭据」让用户去装客户端。
    if (portable) {
      const error = new Error("CROLI_DEVICE_KEY_PKCS8 / CROLI_DEVICE_KEY_FILE 提供的设备私钥无效（需 PKCS#8 base64 或 PEM）")
      error.code = "croli_device_key_invalid"
      throw error
    }
    return null
  }
  memo = identity
  return identity
}

/** 测试用：清掉进程内缓存。 */
export function resetDeviceIdentityCache() {
  memo = null
  identityByText.clear()
}

/**
 * 生成一次请求的四个设备头。
 *
 * @param {{ sk: string, method: string, url: string, body?: string | Uint8Array | null, identity?: object, now?: () => number, nonce?: () => string }} input
 * @returns {Record<string, string>}
 */
export function deviceSignHeaders({ sk, method, url, body, identity, now = Date.now, nonce = () => randomBytes(16).toString("hex") }) {
  // identity 显式传 null 表示「没有凭据」，不要回退到本机凭据（测试与无凭据场景用）。
  const device = identity === undefined ? loadDeviceIdentity() : identity
  if (!device) {
    const error = new Error("未找到 Croli 设备凭据：请先安装并登录 Croli 官方客户端（secret:free-device-key.croli）")
    error.code = "croli_device_credential_missing"
    throw error
  }
  if (!sk) {
    const error = new Error("缺少 Croli 网关 Key")
    error.code = "croli_gateway_key_missing"
    throw error
  }
  const pathname = new URL(url).pathname
  const timestamp = String(Math.floor(now() / 1000))
  const nonceHex = nonce()
  const bodyBytes = body == null ? Buffer.alloc(0) : typeof body === "string" ? Buffer.from(body, "utf8") : Buffer.from(body)
  const canonical = [
    String(method || "POST").toUpperCase(),
    pathname,
    timestamp,
    nonceHex,
    sha256hex(bodyBytes),
    sha256hex(Buffer.from(sk, "utf8")),
  ].join("\n")
  const signature = sign("sha256", Buffer.from(canonical, "utf8"), {
    key: device.key,
    dsaEncoding: "der",
  }).toString("base64url")
  return {
    "x-croli-device-id": device.deviceId,
    "x-croli-timestamp": timestamp,
    "x-croli-nonce": nonceHex,
    "x-croli-signature": signature,
  }
}
