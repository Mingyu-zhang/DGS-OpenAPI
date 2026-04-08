# DGS 4.0 文件加解密 Python API 客户端

> 基于 `asyncio` + `aiohttp`，覆盖 DGS 4.0 全部接口，内置令牌桶限流、指数退避重试、延迟统计与错误统计。

---

## 目录

- [环境要求](#环境要求)
- [快速开始](#快速开始)
- [接口规则](#接口规则)
- [客户端参数](#客户端参数)
- [接口列表](#接口列表)
  - [1. 授权检测](#1-授权检测-check_license)
  - [2. 文件加密](#2-文件加密-encrypt)
  - [3. 文件解密](#3-文件解密-decrypt)
  - [4. 密文判断](#4-密文判断-is_encrypt)
  - [5. 密级转换](#5-密级转换-secret_change)
  - [6. 外发加密](#6-外发加密-fd_encrypt)
- [批量高并发接口](#批量高并发接口)
  - [batch_encrypt](#batch_encrypt)
  - [batch_decrypt](#batch_decrypt)
- [统计与监控](#统计与监控)
- [错误码参考](#错误码参考)
- [注意事项](#注意事项)

---

## 环境要求

```bash
Python >= 3.9
pip install aiohttp tenacity
```

---

## 快速开始

```python
import asyncio
from dgs_client import DGSClient

async def main():
    async with DGSClient(base_url="http://localhost:8080") as client:
        # 1. 先检测授权
        lic = await client.check_license()
        assert lic.success, "DGS 未授权！"

        # 2. 加密单个文件
        resp = await client.encrypt(
            account="sgy1",
            psd="your_password",     # 明文，客户端自动转 MD5
            src_file=r"d:\test.doc",
            dst_file=r"d:\enc\test.doc",
        )
        print(resp)   # DGSResponse(OK, latency=23.4ms, msg='')

asyncio.run(main())
```

---

## 接口规则

| 规则项 | 说明 |
|--------|------|
| 传输方式 | HTTP |
| 请求方式 | GET / POST |
| 数据格式 | JSON（`Content-Type: application/json;charset=UTF-8`） |
| 字符编码 | UTF-8 |
| 认证方式 | 账号 + 密码（MD5），所有接口须经 iim 授权检测 |
| 响应格式 | JSON，统一字段：`success`（bool）、`message`（string） |

**HTTP 状态码：**

| 状态码 | 含义 |
|--------|------|
| 200 | 成功 |
| 400 | 请求参数错误 |
| 401 | 权限认证失败 |
| 404 | 请求路径错误 |
| 500 | 系统错误 |

---

## 客户端参数

```python
DGSClient(
    base_url         = "http://localhost:8080",  # DGS 服务根地址
    timeout          = 30.0,   # 单次请求超时（秒）
    max_retries      = 3,      # 网络异常最大重试次数
    retry_min_wait   = 0.5,    # 重试最小等待（秒，指数退避）
    retry_max_wait   = 8.0,    # 重试最大等待（秒）
    qps              = 0,      # 每秒最大请求数，0=不限流
    connector_limit  = 100,    # TCP 连接池上限
    psd_as_md5       = True,   # True=自动将明文密码转 MD5
)
```

---

## 接口列表

### 1. 授权检测 `check_license`

| 项目 | 说明 |
|------|------|
| URL  | `GET /DGS/dg/interface/checkLicense` |
| 功能 | 检测服务器是否已授予 iim 授权，**建议每次业务流程开始前调用** |
| 认证 | 无需 Token |

**调用示例：**

```python
resp = await client.check_license()
```

**成功响应（JSON）：**

```json
{
  "授权成功！": 1006,
  "success": true
}
```

**失败响应：**

```json
{
  "success": false,
  "message": "未授权"
}
```

---

### 2. 文件加密 `encrypt`

| 项目 | 说明 |
|------|------|
| URL  | `POST /DGS/dg/interface/dgEncrypt` |
| 功能 | 对指定文件进行加密，支持单/多文件 |

**请求参数：**

| 参数名 | 类型 | 必填 | 说明 |
|--------|------|------|------|
| account | String | ✅ | 管理员分配的专用加解密账号 |
| psd | String | ✅ | 密码（明文或 MD5 均可） |
| srcFile | String | ✅ | 待加密文件全路径；多文件用 `*` 分隔 |
| dstFile | String | ✅ | 加密后存放路径（单文件含文件名，多文件只含目录） |

**调用示例：**

```python
# 单文件
resp = await client.encrypt(
    account="sgy1", psd="pwd",
    src_file=r"d:\test.doc",
    dst_file=r"d:\enc\test.doc",
)

# 多文件
resp = await client.encrypt(
    account="sgy1", psd="pwd",
    src_file=r"d:\a.doc*d:\b.doc",
    dst_file=r"d:\enc",
)
```

**请求体（JSON）：**

```json
{
  "account": "sgy1",
  "psd": "a1a97d559f25c58a1b7377a562d674ef",
  "srcFile": "d:\\test.doc",
  "dstFile": "d:\\enc\\test.doc"
}
```

**响应示例：**

```json
// 成功
{ "success": true }

// 失败：加密策略获取失败
{ "success": false, "message": "加密槽获取失败" }

// 失败：账号密码错误
{ "success": false, "message": "用户校验失败，请检查用户名或者密码" }

// 失败：源文件不存在
{
  "data": null,
  "code": 1,
  "msg": "Failed to parsing parameter.源文件 C:\\Users\\123_1.txt 不存在",
  "retcode": 1009,
  "success": false
}
```

> ⚠️ 不支持压缩包文件；目标目录不存在返回错误；同名文件自动覆盖。

---

### 3. 文件解密 `decrypt`

| 项目 | 说明 |
|------|------|
| URL  | `POST /DGS/dg/interface/dgDecrypt` |
| 功能 | 对加密文件进行解密，支持单/多文件及压缩包穿透 |

**请求参数：**

| 参数名 | 类型 | 必填 | 说明 |
|--------|------|------|------|
| account | String | ✅ | 专用加解密账号 |
| psd | String | ✅ | 密码（MD5） |
| srcFile | String | ✅ | 待解密文件全路径；多文件用 `*` 分隔 |
| dstFile | String | ✅ | 解密后存放路径 |
| internalIdentifier | String | ❌ | 解密槽（上游有权限判定业务时传入，否则空） |

**调用示例：**

```python
resp = await client.decrypt(
    account="sgy1", psd="pwd",
    src_file=r"d:\enc\test.doc",
    dst_file=r"d:\plain\test.doc",
    internal_identifier="dept_rd",   # 可选
)
```

**请求体（JSON）：**

```json
{
  "account": "sgy1",
  "psd": "a1a97d559f25c58a1b7377a562d674ef",
  "srcFile": "d:\\enc\\test.doc",
  "dstFile": "d:\\plain\\test.doc",
  "internalIdentifier": "dept_rd"
}
```

**响应示例：**

```json
// 成功
{ "success": true }

// 失败
{ "success": false, "message": "解密失败" }
```

> 压缩包穿透支持 `.zip` / `.rar` / `.7z`，输出为 `.zip`。

---

### 4. 密文判断 `is_encrypt`

| 项目 | 说明 |
|------|------|
| URL  | `POST /DGS/dg/interface/dgIsEncrypt` |
| 功能 | 判断文件是否为密文，仅支持单文件 |

**请求参数：**

| 参数名 | 类型 | 必填 | 说明 |
|--------|------|------|------|
| srcFile | String | ✅ | 待判断文件全路径（含文件名） |
| sysName | String | ❌ | 调用方系统名（日志追踪用） |
| serialNumber | String | ❌ | 业务流水号（日志追踪用） |

**调用示例：**

```python
resp = await client.is_encrypt(
    src_file=r"d:\test.doc",
    sys_name="OA",
    serial_number="SN-20260408-001",
)
is_enc = resp.raw.get("isEncrypt", False)
```

**请求体（JSON）：**

```json
{
  "srcFile": "d:\\test.doc",
  "sysName": "OA",
  "serialNumber": "SN-20260408-001"
}
```

**响应示例：**

```json
// 明文
{ "isEncrypt": false, "success": true }

// 密文
{ "isEncrypt": true, "success": true }

// 判断异常
{ "isEncrypt": false, "success": false, "message": "文件不存在" }
```

> ⚠️ 不支持多文件，不支持压缩包穿透。

---

### 5. 密级转换 `secret_change`

| 项目 | 说明 |
|------|------|
| URL  | `POST /DGS/dg/interface/dgSecretChange` |
| 功能 | 变更加密文件的加密槽（密级），**原地覆盖源文件** |

**请求参数：**

| 参数名 | 类型 | 必填 | 说明 |
|--------|------|------|------|
| account | String | ✅ | 专用加解密账号 |
| psd | String | ✅ | 密码（MD5） |
| srcFile | String | ✅ | 原文件全路径 |
| internalIdentifierOld | String | ❌ | 文件当前加密槽 |
| internalIdentifierNew | String | ❌ | 目标加密槽 |

**调用示例：**

```python
resp = await client.secret_change(
    account="sgy1", psd="pwd",
    src_file=r"d:\enc\report.doc",
    internal_identifier_old="dept_a",
    internal_identifier_new="dept_b",
)
```

**请求体（JSON）：**

```json
{
  "account": "sgy1",
  "psd": "a1a97d559f25c58a1b7377a562d674ef",
  "srcFile": "d:\\enc\\report.doc",
  "internalIdentifierOld": "dept_a",
  "internalIdentifierNew": "dept_b"
}
```

**响应示例：**

```json
// 成功
{ "success": true }

// 失败：加密槽与文件不匹配
{ "success": false, "message": "加密槽错误" }

// 失败
{ "success": false, "message": "企业码获取失败" }
```

> ⚠️ 仅支持单文件，不支持多文件和压缩包。

---

### 6. 外发加密 `fd_encrypt`

| 项目 | 说明 |
|------|------|
| URL  | `POST /DGS/dg/interface/fdEncrypt` |
| 功能 | 对明文文件进行外发加密，支持单/多文件及压缩包 |

**请求参数：**

| 参数名 | 类型 | 必填 | 说明 |
|--------|------|------|------|
| account | String | ✅ | 专用加解密账号 |
| srcFile | String | ✅ | 源文件路径；多文件用 `*` 分隔 |
| dstFile | String | ✅ | 目标路径 |
| canPrint | bool | ❌ | 是否允许打印（默认 true） |
| canModify | bool | ❌ | 是否允许修改（默认 false） |
| integrationBrowser | bool | ❌ | 是否一体化浏览器（默认 false） |
| fdreaderName | String | ❌ | 外发浏览器名称，如 `fdreader.exe` |
| restrictByTime | int | ❌ | 打开天数限制，-1=不限制 |
| restrictByCounts | int | ❌ | 打开次数限制，-1=不限制 |

**调用示例：**

```python
resp = await client.fd_encrypt(
    account="sgy",
    src_file=r"\\server\share\doc.txt",
    dst_file=r"\\server\share\enc\doc.docx",
    can_print=True,
    can_modify=False,
    restrict_by_time=3,
    restrict_by_counts=5,
)
```

**请求体（JSON）：**

```json
{
  "account": "sgy",
  "srcFile": "\\\\server\\share\\doc.txt",
  "dstFile": "\\\\server\\share\\enc\\doc.docx",
  "canPrint": true,
  "canModify": false,
  "integrationBrowser": false,
  "restrictByTime": 3,
  "restrictByCounts": 5
}
```

**响应示例：**

```json
// 成功
{ "success": true }

// 失败
{ "success": false, "message": "制作失败" }
```

---

## 批量高并发接口

### `batch_encrypt`

```python
tasks = [
    {"account": "sgy1", "psd": "pwd",
     "src_file": f"d:\\src\\file_{i}.doc",
     "dst_file": f"d:\\enc\\file_{i}.doc"}
    for i in range(100)
]

async with DGSClient(base_url=BASE_URL, qps=30, connector_limit=50) as client:
    results = await client.batch_encrypt(tasks, concurrency=20)
    ok = sum(1 for r in results if r.success)
    print(f"成功 {ok}/{len(tasks)}")
```

### `batch_decrypt`

```python
tasks = [
    {"account": "sgy1", "psd": "pwd",
     "src_file": f"d:\\enc\\file_{i}.doc",
     "dst_file": f"d:\\plain\\file_{i}.doc",
     "internal_identifier": "dept_rd"}   # 可选
    for i in range(100)
]

async with DGSClient(base_url=BASE_URL, qps=30) as client:
    results = await client.batch_decrypt(tasks, concurrency=20)
```

---

## 统计与监控

```python
# 获取实时统计快照
stats = client.get_stats()
print(stats)
```

**输出示例：**

```json
{
  "total_requests": 100,
  "success_requests": 97,
  "failed_requests": 3,
  "retry_count": 5,
  "avg_latency_ms": 42.7,
  "error_counter": {
    "用户校验失败，请检查用户名或者密码": 1,
    "加密槽获取失败": 2,
    "retry_exhausted": 0
  }
}
```

| 字段 | 说明 |
|------|------|
| total_requests | 总请求次数 |
| success_requests | 成功次数 |
| failed_requests | 失败次数 |
| retry_count | 累计重试次数 |
| avg_latency_ms | 平均响应延迟（毫秒） |
| error_counter | 按错误消息分组的计数 |

---

## 错误码参考

| retcode | HTTP状态 | 含义 |
|---------|----------|------|
| 1006 | 200 | 授权成功 |
| 1009 | 200 | 参数解析失败（如源文件不存在） |
| — | 400 | 请求参数错误 |
| — | 401 | 权限认证失败 |
| — | 404 | 请求路径错误 |
| — | 500 | 系统内部错误 |

**业务错误消息：**

| message | 含义 |
|---------|------|
| 用户校验失败，请检查用户名或者密码 | 账号或密码错误 |
| 加密槽获取失败 | 用户加密策略获取失败 |
| 加密槽错误 | 密级转换时加密槽与文件不匹配 |
| 企业码获取失败 | 系统配置问题 |
| 解密失败 | 解密操作失败（详情看后台日志） |
| 制作失败 | 外发加密失败 |

> 📌 接口返回 `success=false` 或 retcode 异常时，**优先查看 DGS 服务后台日志**获取详细原因。

---

## 注意事项

1. **DGS 服务器**：Tomcat 需以管理员权限运行，Tomcat 配置须设置 UTF-8 编码。
2. **路径转义**：JSON 请求中路径反斜杠须转义，如 `d:\\enc\\test.doc` 或 `\\\\server\\share\\file.txt`。
3. **路径唯一性**：源文件与目标文件的全路径必须不同。
4. **联调建议**：上线前用 Postman 验证，请求头设置 `Content-Type: application/json;charset=UTF-8`。
5. **密码格式**：`psd` 字段接受 MD5 或明文（客户端 `psd_as_md5=True` 时自动转 MD5）。
