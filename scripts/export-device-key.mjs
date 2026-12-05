#!/usr/bin/env node
// 把本机 Windows 凭据管理器里的 Croli 设备私钥导出，供云端 / Docker / 非 Windows 部署使用。
//
// 网关 ds.croli.net 对每个请求都强制设备签名，私钥只存在于装了官方客户端的本机
// （secret:free-device-key.croli）。云端没有这把钥匙，就要从本机带过去：
//
//   node scripts/export-device-key.mjs croli-device.key   # 直接写成 UTF-8 文件（推荐）
//   node scripts/export-device-key.mjs                    # 私钥 base64 打到 stdout，device_id 打到 stderr
//
// 推荐带文件名：脚本自己用 UTF-8 写盘。PowerShell 的 `> file` 会把 stdout 重编码成
// UTF-16LE（带 BOM），云端按 UTF-8 读会解析失败；直接写文件避开这个坑。
//
// 然后在云端二选一：
//   登录卡片第三栏「设备私钥」直接粘贴文件内容（推荐）
//   export CROLI_DEVICE_KEY_PKCS8="<那行 base64>"  或  CROLI_DEVICE_KEY_FILE=/path/to/croli-device.key
//
// 只在 Windows 本机跑。私钥是敏感凭据，自行妥善保管，别提交进仓库。
import { createPrivateKey, createPublicKey } from "node:crypto"
import { writeFileSync } from "node:fs"
import { readCredentialFromWindows, deviceIdOf } from "../src/device-sign.mjs"

const b64 = readCredentialFromWindows()
if (!b64) {
  console.error("未读到设备凭据：请确认本机已安装并登录 Croli 官方客户端（secret:free-device-key.croli）。")
  process.exit(1)
}
const key = createPrivateKey({ key: Buffer.from(b64, "base64"), format: "der", type: "pkcs8" })
const deviceId = deviceIdOf(createPublicKey(key))
const outFile = process.argv[2]
if (outFile) {
  writeFileSync(outFile, b64 + "\n", "utf8")
  console.error(`device_id = ${deviceId}`)
  console.error(`已写入 ${outFile}（UTF-8，${b64.length} 字符）。把内容粘到云端登录第三栏「设备私钥」，或设 CROLI_DEVICE_KEY_FILE 指向它。`)
} else {
  console.error(`device_id = ${deviceId}`)
  console.error("把下面这行设为云端环境变量 CROLI_DEVICE_KEY_PKCS8（或存成文件用 CROLI_DEVICE_KEY_FILE 指向）：")
  process.stdout.write(b64 + "\n")
}