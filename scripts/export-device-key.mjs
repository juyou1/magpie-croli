#!/usr/bin/env node
// 把本机 Windows 凭据管理器里的 Croli 设备私钥导出，供云端 / Docker / 非 Windows 部署使用。
//
// 网关 ds.croli.net 对每个请求都强制设备签名，私钥只存在于装了官方客户端的本机
// （secret:free-device-key.croli）。云端没有这把钥匙，就要从本机带过去：
//
//   node scripts/export-device-key.mjs            # 私钥 base64 打到 stdout，device_id 打到 stderr
//   node scripts/export-device-key.mjs > croli-device.key   # 存成文件
//
// 然后在云端二选一：
//   export CROLI_DEVICE_KEY_PKCS8="<那行 base64>"
//   export CROLI_DEVICE_KEY_FILE=/path/to/croli-device.key
//
// 只在 Windows 本机跑。私钥是敏感凭据，自行妥善保管，别提交进仓库。
import { createPrivateKey, createPublicKey } from "node:crypto"
import { readCredentialFromWindows, deviceIdOf } from "../src/device-sign.mjs"

const b64 = readCredentialFromWindows()
if (!b64) {
  console.error("未读到设备凭据：请确认本机已安装并登录 Croli 官方客户端（secret:free-device-key.croli）。")
  process.exit(1)
}
const key = createPrivateKey({ key: Buffer.from(b64, "base64"), format: "der", type: "pkcs8" })
console.error(`device_id = ${deviceIdOf(createPublicKey(key))}`)
console.error("把下面这行设为云端环境变量 CROLI_DEVICE_KEY_PKCS8（或存成文件用 CROLI_DEVICE_KEY_FILE 指向）：")
process.stdout.write(b64 + "\n")