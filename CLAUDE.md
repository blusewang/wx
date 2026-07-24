# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## 项目概述

这是一个微信 API 的 Go SDK（`github.com/blusewang/wx`），支持两类微信业务：
- **应用账号**（公众号/服务号/小程序/App）—— 包 `wx`，数据定义在 `mp_api/`
- **商户账号**（支付 V2 + V3，含服务商模式）—— 包 `wx`，数据定义在 `mch_api/`（V2）和 `mch_api_v3/`（V3）

设计哲学：不做重体量框架级封装，而是微信官方文档的 Go 版工具箱。开发者可自由使用内置数据结构或自行定义。

## 构建与测试

```bash
# 运行所有测试
go test ./...

# 运行单个包的测试
go test -v .

# 运行单个测试函数
go test -v -run TestFunctionName .
```

注意：当前测试文件（`mch_test.go`、`mp_test.go`）使用旧版 API 签名，编译会失败。修改测试时注意匹配当前接口（如 `RegisterHook` 的函数签名增加了 `ctx context.Context` 参数，`NewMchAccount` 改用 functional options 模式）。

## 核心架构

### 两个核心账户对象

1. **`MpAccount`**（`mp.go`）— 应用账号，三个核心行为：
   - `UrlSign(url)` — 微信网页 JS-SDK 签名
   - `ReadMessage(req)` — 读取/解密被动消息通知
   - `NewMpReq(path)` — 发起主动请求，返回 `MpRequester` 接口

2. **`MchAccount`**（`mch.go`）— 商户账号，通过 functional options 模式初始化：
   ```go
   ma := wx.NewMchAccount(mchId,
       wx.MchWithCertFilePath("cert.pem", "key.pem"),  // 必填：证书
       wx.MchWithPublicKey(pubKey, pubKeyId),           // 公钥模式
       // 或 wx.MchWithPlatformCertificates(ctx, certs) // 平台证书模式
       wx.MchWithV2Secret("..."),  // 可选
       wx.MchWithV3Secret("..."),  // 可选
   )
   if ma.Err != nil { /* 处理构造错误 */ }
   ```
   - `NewMchReq(api)` — V2 API 请求（XML），返回 `IMchRequester`
   - `NewMchReqV3(api)` — V3 API 请求（JSON），返回 `IMchV3Requester`

### 链式请求构建器（Builder Pattern）

所有请求都通过链式调用构建和执行：

- **V2 商户请求** `IMchRequester`：`Send(data).UseHMacSign().UsePrivateCert().Bind(&res).Do(ctx)`
- **V3 商户请求** `IMchV3Requester`：`Send(data).Bind(&res).Do(ctx, http.MethodPost)` 或 `.Upload(ctx, fileName, raw)`
- **应用请求** `MpRequester`：`Query(params).SendData(body).Bind(&res).Do(ctx)` 或 `.Upload(ctx, reader, ext)` 或 `.Download(ctx)`

V2 请求通过反射自动填充 `MchBase`（MchId、NonceStr、Sign），V3 请求通过 RSA-SHA256 自动签名并设置 `Authorization` 头。

### V3 证书管理（`mch_credential.go`）

`MchCredential` 统一管理两种 V3 证书模式：
- **公钥模式**：用户传入微信支付公钥 + 公钥 ID，用于验签和加密
- **平台证书模式**：SDK 自动下载微信平台证书，`bestCert()` 返回最晚过期的证书

初始化时若使用平台证书模式，会自动触发首次证书下载。业务方需自行实现定时更新（调用 `GetCertificate(ctx)` 或直接访问 `DownloadV3Cert`）。

### HTTP 客户端（`http_client.go`）

- 全局单例 `*http.Client`，通过 `client(ctx)` 获取，每次调用更新 `ctx`
- `mt`（自定义 `RoundTripper`）在每次请求前后调用 `_hook`，实现全局 HTTP 拦截
- `RegisterHook(fn)` 注册全局钩子，用于日志/监控

### 工具函数（`utils.go`）

- `H` — `map[string]any` 别名，用于灵活的 map 构造
- `NewRandStr(n)` — 微信要求的随机字符串
- `SafeString(str, length)` / `LimitString(str, length)` — 商户平台/公众号的字符限制处理
- `obj2map` + `mapSortByKey` — 反射将 struct 转 map 并按 key 排序，用于 V2 签名

### 目录结构约定

| 目录 | 职责 |
|------|------|
| `wx`（根包） | 核心账户对象、请求构建器、HTTP 客户端、工具函数 |
| `mp_api/` | 应用账号的 API 路径常量 + 请求/响应数据结构 |
| `mch_api/` | 商户 V2 的 API 路径常量 + 请求/响应数据结构（XML） |
| `mch_api_v3/` | 商户 V3 的 API 路径常量 + 请求/响应数据结构（JSON） |

API 子包只放数据定义（常量 + struct），不放逻辑。开发者可参考已有结构自行扩展未实现的 API。

### 关键设计约定

- V2 请求体传 **指针**（`Send(&data)`），因为反射签名需要修改 `MchBase` 字段
- V3 请求体传值或指针均可（JSON 编码）
- `MchApi` / `MchApiV3` / `MpApi` 都是 `string` 的类型别名，代表 API URL 路径片段
- 如果 API 路径以 `http` 开头，则直接作为完整 URL，不拼接微信域名
- V3 响应验签在 `mchReqV3.Do()` 内自动完成（`OtherCertificates` 除外，因为是获取证书本身的接口）
