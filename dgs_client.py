"""
DGS 4.0 文件加解密 API 客户端
============================
覆盖所有接口，支持高并发 I/O、限流、延迟统计、错误统计。

接口清单:
  1. check_license        - iim 授权检测
  2. encrypt              - 文件加密（单/多文件）
  3. decrypt              - 文件解密（单/多文件，支持压缩包穿透）
  4. is_encrypt           - 密文判断
  5. secret_change        - 密级转换（加密槽）
  6. fd_encrypt           - 外发加密

依赖:
    pip install aiohttp tenacity
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import aiohttp
from tenacity import (
    AsyncRetrying,
    RetryError,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

# ---------------------------------------------------------------------------
# 日志配置
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
)
logger = logging.getLogger("DGSClient")


# ---------------------------------------------------------------------------
# 统计数据容器
# ---------------------------------------------------------------------------
@dataclass
class _Stats:
    """轻量级线程/协程安全计数器（基于 asyncio，单进程内使用）"""

    total_requests: int = 0
    success_requests: int = 0
    failed_requests: int = 0
    retry_count: int = 0
    total_latency_ms: float = 0.0
    error_counter: Dict[str, int] = field(default_factory=dict)

    # ---- 计算属性 ----
    @property
    def avg_latency_ms(self) -> float:
        if self.total_requests == 0:
            return 0.0
        return self.total_latency_ms / self.total_requests

    def record_error(self, error_key: str) -> None:
        self.error_counter[error_key] = self.error_counter.get(error_key, 0) + 1

    def snapshot(self) -> Dict[str, Any]:
        return {
            "total_requests": self.total_requests,
            "success_requests": self.success_requests,
            "failed_requests": self.failed_requests,
            "retry_count": self.retry_count,
            "avg_latency_ms": round(self.avg_latency_ms, 2),
            "error_counter": dict(self.error_counter),
        }


# ---------------------------------------------------------------------------
# 限流器（令牌桶算法）
# ---------------------------------------------------------------------------
class TokenBucket:
    """
    令牌桶限流器（异步安全）。

    Args:
        rate:     每秒补充的令牌数（即 QPS 上限）
        capacity: 桶容量（允许的突发请求数）
    """

    def __init__(self, rate: float, capacity: float) -> None:
        self._rate = rate
        self._capacity = capacity
        self._tokens = capacity
        self._last_refill = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self, tokens: float = 1.0) -> None:
        """等待直到令牌充足（会自动阻塞调用方协程）"""
        while True:
            async with self._lock:
                now = time.monotonic()
                elapsed = now - self._last_refill
                self._tokens = min(
                    self._capacity, self._tokens + elapsed * self._rate
                )
                self._last_refill = now
                if self._tokens >= tokens:
                    self._tokens -= tokens
                    return
            # 令牌不足，短暂让出事件循环后重试
            await asyncio.sleep(1.0 / self._rate)


# ---------------------------------------------------------------------------
# 响应模型
# ---------------------------------------------------------------------------
@dataclass
class DGSResponse:
    """统一响应模型"""

    success: bool
    message: str = ""
    data: Optional[Any] = None
    raw: Dict[str, Any] = field(default_factory=dict)
    latency_ms: float = 0.0
    http_status: int = 200

    def __repr__(self) -> str:
        status_str = "OK" if self.success else "FAIL"
        return (
            f"DGSResponse({status_str}, latency={self.latency_ms:.1f}ms, "
            f"msg={self.message!r})"
        )


# ---------------------------------------------------------------------------
# 主客户端
# ---------------------------------------------------------------------------
class DGSClient:
    """
    DGS 4.0 异步 HTTP 客户端。

    基本用法::

        async with DGSClient(base_url="http://dgs-server:8080") as client:
            ok = await client.check_license()
            resp = await client.encrypt(
                account="sgy1",
                psd="plaintext_or_md5",
                src_file=r"d:\\doc.docx",
                dst_file=r"d:\\enc\\doc.docx",
            )
            print(resp)

    高并发用法（批量加密）::

        async with DGSClient(base_url="http://dgs-server:8080", qps=20) as client:
            tasks = [
                client.encrypt(account, psd, src, dst)
                for src, dst in file_pairs
            ]
            results = await asyncio.gather(*tasks, return_exceptions=True)

    Args:
        base_url:         DGS 服务根地址，例如 ``http://localhost:8080``
        timeout:          单次请求超时秒数（默认 30）
        max_retries:      失败重试次数（默认 3）
        retry_min_wait:   重试最小等待秒（默认 0.5）
        retry_max_wait:   重试最大等待秒（默认 8）
        qps:              每秒最大请求数，0 表示不限流（默认 0）
        connector_limit:  连接池最大连接数（默认 100）
        psd_as_md5:       True 时自动将密码转为 MD5（默认 True）
    """

    # 接口路径常量
    _PATH_CHECK_LICENSE = "/DGS/dg/interface/checkLicense"
    _PATH_ENCRYPT = "/DGS/dg/interface/dgEncrypt"
    _PATH_DECRYPT = "/DGS/dg/interface/dgDecrypt"
    _PATH_IS_ENCRYPT = "/DGS/dg/interface/dgIsEncrypt"
    _PATH_SECRET_CHANGE = "/DGS/dg/interface/dgSecretChange"
    _PATH_FD_ENCRYPT = "/DGS/dg/interface/fdEncrypt"

    def __init__(
        self,
        base_url: str = "http://localhost:8080",
        timeout: float = 30.0,
        max_retries: int = 3,
        retry_min_wait: float = 0.5,
        retry_max_wait: float = 8.0,
        qps: float = 0,
        connector_limit: int = 100,
        psd_as_md5: bool = True,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout = aiohttp.ClientTimeout(total=timeout)
        self._max_retries = max_retries
        self._retry_min_wait = retry_min_wait
        self._retry_max_wait = retry_max_wait
        self._connector_limit = connector_limit
        self._psd_as_md5 = psd_as_md5
        self._stats = _Stats()
        self._rate_limiter: Optional[TokenBucket] = (
            TokenBucket(rate=qps, capacity=max(qps, 1)) if qps > 0 else None
        )
        self._session: Optional[aiohttp.ClientSession] = None

    # ------------------------------------------------------------------ #
    # 生命周期
    # ------------------------------------------------------------------ #
    async def __aenter__(self) -> "DGSClient":
        await self._ensure_session()
        return self

    async def __aexit__(self, *_: Any) -> None:
        await self.close()

    async def _ensure_session(self) -> None:
        if self._session is None or self._session.closed:
            connector = aiohttp.TCPConnector(limit=self._connector_limit)
            self._session = aiohttp.ClientSession(
                connector=connector,
                timeout=self._timeout,
                headers={
                    "Content-Type": "application/json;charset=UTF-8",
                    "Accept": "application/json",
                },
            )

    async def close(self) -> None:
        """手动关闭会话（不使用上下文管理器时调用）"""
        if self._session and not self._session.closed:
            await self._session.close()

    # ------------------------------------------------------------------ #
    # 内部工具
    # ------------------------------------------------------------------ #
    @staticmethod
    def _md5(text: str) -> str:
        return hashlib.md5(text.encode("utf-8")).hexdigest()

    def _prepare_psd(self, psd: str) -> str:
        """根据 psd_as_md5 设置决定是否自动转 MD5"""
        if self._psd_as_md5 and len(psd) != 32:
            return self._md5(psd)
        return psd

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        json_body: Optional[Dict[str, Any]] = None,
    ) -> DGSResponse:
        """
        核心请求方法：限流 → 重试 → 统计。

        Args:
            method:    HTTP 方法，"GET" 或 "POST"
            path:      接口路径（以 / 开头）
            params:    URL 查询参数
            json_body: POST JSON 请求体
        """
        await self._ensure_session()
        url = self._base_url + path

        # 限流
        if self._rate_limiter:
            await self._rate_limiter.acquire()

        self._stats.total_requests += 1
        t0 = time.monotonic()

        try:
            async for attempt in AsyncRetrying(
                stop=stop_after_attempt(self._max_retries),
                wait=wait_exponential(
                    min=self._retry_min_wait, max=self._retry_max_wait
                ),
                retry=retry_if_exception_type(
                    (aiohttp.ClientConnectionError, asyncio.TimeoutError)
                ),
                reraise=True,
            ):
                with attempt:
                    if attempt.retry_state.attempt_number > 1:
                        self._stats.retry_count += 1
                        logger.warning(
                            "Retry #%d → %s",
                            attempt.retry_state.attempt_number - 1,
                            url,
                        )
                    async with self._session.request(
                        method,
                        url,
                        params=params,
                        json=json_body,
                    ) as resp:
                        latency_ms = (time.monotonic() - t0) * 1000
                        self._stats.total_latency_ms += latency_ms
                        http_status = resp.status

                        if http_status == 200:
                            raw: Dict[str, Any] = await resp.json(
                                content_type=None
                            )
                        else:
                            raw = {
                                "success": False,
                                "message": f"HTTP {http_status}",
                            }
                            self._stats.record_error(f"HTTP_{http_status}")

                        success = bool(raw.get("success", False))
                        message = raw.get("message", raw.get("msg", ""))

                        if success:
                            self._stats.success_requests += 1
                        else:
                            self._stats.failed_requests += 1
                            err_key = message or "unknown_error"
                            self._stats.record_error(err_key)
                            logger.warning(
                                "[%s] failed: %s | latency=%.1fms",
                                path,
                                message,
                                latency_ms,
                            )

                        logger.debug(
                            "[%s] success=%s latency=%.1fms",
                            path,
                            success,
                            latency_ms,
                        )
                        return DGSResponse(
                            success=success,
                            message=message,
                            data=raw.get("data"),
                            raw=raw,
                            latency_ms=round(latency_ms, 2),
                            http_status=http_status,
                        )

        except RetryError as exc:
            latency_ms = (time.monotonic() - t0) * 1000
            self._stats.total_latency_ms += latency_ms
            self._stats.failed_requests += 1
            err_msg = f"RetryExhausted: {exc}"
            self._stats.record_error("retry_exhausted")
            logger.error("[%s] %s", path, err_msg)
            return DGSResponse(
                success=False,
                message=err_msg,
                latency_ms=round(latency_ms, 2),
                http_status=0,
            )
        except Exception as exc:  # noqa: BLE001
            latency_ms = (time.monotonic() - t0) * 1000
            self._stats.total_latency_ms += latency_ms
            self._stats.failed_requests += 1
            err_msg = f"{type(exc).__name__}: {exc}"
            self._stats.record_error(type(exc).__name__)
            logger.error("[%s] unexpected error: %s", path, err_msg)
            return DGSResponse(
                success=False,
                message=err_msg,
                latency_ms=round(latency_ms, 2),
                http_status=0,
            )

    # ------------------------------------------------------------------ #
    # 接口 1：iim 授权检测
    # ------------------------------------------------------------------ #
    async def check_license(self) -> DGSResponse:
        """
        检测是否已授予 iim 授权。

        请求方式: GET
        URL: /DGS/dg/interface/checkLicense

        Returns:
            DGSResponse:
                - success: True 表示授权正常
                - raw["授权成功！"]: 1006 表示授权码有效

        Example::

            resp = await client.check_license()
            if not resp.success:
                raise RuntimeError("DGS 未授权，无法继续")
        """
        return await self._request("GET", self._PATH_CHECK_LICENSE)

    # ------------------------------------------------------------------ #
    # 接口 2：文件加密
    # ------------------------------------------------------------------ #
    async def encrypt(
        self,
        account: str,
        psd: str,
        src_file: str,
        dst_file: str,
    ) -> DGSResponse:
        """
        对指定文件进行加密（支持单文件/多文件）。

        请求方式: POST
        URL: /DGS/dg/interface/dgEncrypt

        Args:
            account:  管理员分配的专用加解密账号
            psd:      账号密码（明文或 MD5，由 psd_as_md5 参数控制自动转换）
            src_file: 待加密文件全路径；多文件用 ``*`` 分隔，
                      例如 ``r"d:\\a.doc*d:\\b.doc"``
            dst_file: 加密后文件存放路径。
                      - 单文件：包含文件名的完整路径
                      - 多文件：只提供目录路径

        Returns:
            DGSResponse:
                - success: True 加密成功，False 失败
                - message: 失败原因描述

        Notes:
            - 不支持压缩包文件
            - 目标目录不存在时返回错误
            - 目标路径已有同名文件时覆盖

        Example::

            # 单文件加密
            resp = await client.encrypt(
                account="sgy1",
                psd="my_password",
                src_file=r"d:\\test.doc",
                dst_file=r"d:\\enc\\test.doc",
            )

            # 多文件加密
            resp = await client.encrypt(
                account="sgy1",
                psd="my_password",
                src_file=r"d:\\a.doc*d:\\b.doc",
                dst_file=r"d:\\enc",
            )
        """
        payload = {
            "account": account,
            "psd": self._prepare_psd(psd),
            "srcFile": src_file,
            "dstFile": dst_file,
        }
        return await self._request("POST", self._PATH_ENCRYPT, json_body=payload)

    # ------------------------------------------------------------------ #
    # 接口 3：文件解密
    # ------------------------------------------------------------------ #
    async def decrypt(
        self,
        account: str,
        psd: str,
        src_file: str,
        dst_file: str,
        internal_identifier: str = "",
    ) -> DGSResponse:
        """
        对加密文件进行解密（支持单文件/多文件/压缩包穿透）。

        请求方式: POST
        URL: /DGS/dg/interface/dgDecrypt

        Args:
            account:             管理员分配的专用加解密账号
            psd:                 账号密码（明文或 MD5）
            src_file:            待解密文件全路径；多文件用 ``*`` 分隔
            dst_file:            解密后文件存放路径。
                                 - 单文件：包含文件名的完整路径
                                 - 多文件：只提供目录路径
            internal_identifier: 解密槽（可选）。
                                 上游系统有解密权限判定业务时传入部门解密槽，
                                 否则传空字符串或不传。

        Returns:
            DGSResponse:
                - success: True 解密成功，False 失败
                - message: 失败原因描述

        Notes:
            - 压缩包穿透解密仅支持 .zip / .rar / .7z，
              制作完成的压缩包格式为 .zip
            - 目标目录不存在时返回错误
            - 目标路径已有同名文件时覆盖

        Example::

            resp = await client.decrypt(
                account="sgy1",
                psd="my_password",
                src_file=r"d:\\enc\\test.doc",
                dst_file=r"d:\\plain\\test.doc",
                internal_identifier="dept_slot",
            )
        """
        payload: Dict[str, Any] = {
            "account": account,
            "psd": self._prepare_psd(psd),
            "srcFile": src_file,
            "dstFile": dst_file,
        }
        if internal_identifier:
            payload["internalIdentifier"] = internal_identifier
        return await self._request("POST", self._PATH_DECRYPT, json_body=payload)

    # ------------------------------------------------------------------ #
    # 接口 4：密文判断
    # ------------------------------------------------------------------ #
    async def is_encrypt(
        self,
        src_file: str,
        sys_name: str = "",
        serial_number: str = "",
    ) -> DGSResponse:
        """
        判断指定文件是否为密文。

        请求方式: POST
        URL: /DGS/dg/interface/dgIsEncrypt

        Args:
            src_file:      待判断文件的全路径（包含文件名）
            sys_name:      调用方系统名称（可选，用于日志追踪）
            serial_number: 调用方业务流水号（可选，用于日志追踪）

        Returns:
            DGSResponse:
                - success:             操作是否正常（异常时为 False）
                - message:             异常原因
                - raw["isEncrypt"]:    True = 密文，False = 明文

        Notes:
            - 不支持多文件
            - 不支持压缩包穿透判断

        Example::

            resp = await client.is_encrypt(src_file=r"d:\\test.doc")
            if resp.success:
                is_enc = resp.raw.get("isEncrypt", False)
                print("密文" if is_enc else "明文")
        """
        payload: Dict[str, Any] = {"srcFile": src_file}
        if sys_name:
            payload["sysName"] = sys_name
        if serial_number:
            payload["serialNumber"] = serial_number
        return await self._request("POST", self._PATH_IS_ENCRYPT, json_body=payload)

    # ------------------------------------------------------------------ #
    # 接口 5：密级转换（加密槽）
    # ------------------------------------------------------------------ #
    async def secret_change(
        self,
        account: str,
        psd: str,
        src_file: str,
        internal_identifier_old: str = "",
        internal_identifier_new: str = "",
    ) -> DGSResponse:
        """
        对加密文件进行密级转换（变更加密槽），转换后覆盖源文件。

        请求方式: POST
        URL: /DGS/dg/interface/dgSecretChange

        Args:
            account:                  管理员分配的专用加解密账号
            psd:                      账号密码（明文或 MD5）
            src_file:                 待转换的原文件全路径
            internal_identifier_old:  文件当前的加密槽（可选）
            internal_identifier_new:  转换目标的加密槽（可选）

        Returns:
            DGSResponse:
                - success: True 转换成功，False 失败
                - message: 失败原因描述

        Notes:
            - 仅支持单文件，不支持多文件及压缩包
            - 若原加密槽与文件不匹配，返回 False，message="加密槽错误"
            - 转换后文件替换源文件（原地覆盖）

        Example::

            resp = await client.secret_change(
                account="sgy1",
                psd="my_password",
                src_file=r"d:\\enc\\report.doc",
                internal_identifier_old="dept_a",
                internal_identifier_new="dept_b",
            )
        """
        payload: Dict[str, Any] = {
            "account": account,
            "psd": self._prepare_psd(psd),
            "srcFile": src_file,
        }
        if internal_identifier_old:
            payload["internalIdentifierOld"] = internal_identifier_old
        if internal_identifier_new:
            payload["internalIdentifierNew"] = internal_identifier_new
        return await self._request(
            "POST", self._PATH_SECRET_CHANGE, json_body=payload
        )

    # ------------------------------------------------------------------ #
    # 接口 6：外发加密
    # ------------------------------------------------------------------ #
    async def fd_encrypt(
        self,
        account: str,
        src_file: str,
        dst_file: str,
        can_print: bool = True,
        can_modify: bool = False,
        integration_browser: bool = False,
        fdreader_name: str = "",
        restrict_by_time: int = -1,
        restrict_by_counts: int = -1,
    ) -> DGSResponse:
        """
        对明文文件进行外发加密（支持单/多文件及压缩包）。

        请求方式: POST
        URL: /DGS/dg/interface/fdEncrypt

        Args:
            account:              管理员分配的专用加解密账号
            src_file:             源文件全路径；多文件用 ``*`` 分隔
            dst_file:             外发加密后文件存放目标路径
            can_print:            是否允许打印（默认 True）
            can_modify:           是否允许修改（默认 False）
            integration_browser:  是否使用一体化浏览器（默认 False）
            fdreader_name:        外发浏览器可执行文件名，与 integration_browser
                                  关联，例如 ``"fdreader.exe"``
            restrict_by_time:     打开天数限制，-1 表示不限制（默认 -1）
            restrict_by_counts:   打开次数限制，-1 表示不限制（默认 -1）

        Returns:
            DGSResponse:
                - success: True 外发加密成功，False 失败
                - message: 失败原因描述

        Example::

            resp = await client.fd_encrypt(
                account="sgy",
                src_file=r"\\\\server\\share\\doc.txt",
                dst_file=r"\\\\server\\share\\enc\\doc.docx",
                can_print=True,
                can_modify=False,
                restrict_by_time=3,
                restrict_by_counts=5,
            )
        """
        payload: Dict[str, Any] = {
            "account": account,
            "srcFile": src_file,
            "dstFile": dst_file,
            "canPrint": can_print,
            "canModify": can_modify,
            "integrationBrowser": integration_browser,
            "restrictByTime": restrict_by_time,
            "restrictByCounts": restrict_by_counts,
        }
        if fdreader_name:
            payload["fdreaderName"] = fdreader_name
        return await self._request("POST", self._PATH_FD_ENCRYPT, json_body=payload)

    # ------------------------------------------------------------------ #
    # 高并发批量接口
    # ------------------------------------------------------------------ #
    async def batch_encrypt(
        self,
        tasks: List[Dict[str, str]],
        concurrency: int = 10,
    ) -> List[DGSResponse]:
        """
        批量并发加密文件。

        Args:
            tasks: 任务列表，每项为包含 account/psd/src_file/dst_file 的字典
            concurrency: 最大并发数（默认 10）

        Returns:
            与 tasks 等长的 DGSResponse 列表，顺序一一对应

        Example::

            tasks = [
                {"account": "sgy1", "psd": "pwd", "src_file": f"d:\\\\f{i}.doc",
                 "dst_file": f"d:\\\\enc\\\\f{i}.doc"}
                for i in range(50)
            ]
            results = await client.batch_encrypt(tasks, concurrency=20)
            ok = sum(1 for r in results if r.success)
            print(f"成功 {ok}/{len(tasks)}")
        """
        semaphore = asyncio.Semaphore(concurrency)

        async def _single(t: Dict[str, str]) -> DGSResponse:
            async with semaphore:
                return await self.encrypt(
                    account=t["account"],
                    psd=t["psd"],
                    src_file=t["src_file"],
                    dst_file=t["dst_file"],
                )

        return list(await asyncio.gather(*[_single(t) for t in tasks]))

    async def batch_decrypt(
        self,
        tasks: List[Dict[str, str]],
        concurrency: int = 10,
    ) -> List[DGSResponse]:
        """
        批量并发解密文件。

        Args:
            tasks: 任务列表，每项字典键：account/psd/src_file/dst_file/
                   internal_identifier（可选）
            concurrency: 最大并发数（默认 10）

        Returns:
            与 tasks 等长的 DGSResponse 列表
        """
        semaphore = asyncio.Semaphore(concurrency)

        async def _single(t: Dict[str, str]) -> DGSResponse:
            async with semaphore:
                return await self.decrypt(
                    account=t["account"],
                    psd=t["psd"],
                    src_file=t["src_file"],
                    dst_file=t["dst_file"],
                    internal_identifier=t.get("internal_identifier", ""),
                )

        return list(await asyncio.gather(*[_single(t) for t in tasks]))

    # ------------------------------------------------------------------ #
    # 统计信息
    # ------------------------------------------------------------------ #
    def get_stats(self) -> Dict[str, Any]:
        """
        获取当前请求统计快照。

        Returns:
            字典，包含以下字段:

            - total_requests:   总请求次数
            - success_requests: 成功次数
            - failed_requests:  失败次数
            - retry_count:      重试总次数
            - avg_latency_ms:   平均延迟（毫秒）
            - error_counter:    按错误类型分组的计数字典

        Example::

            stats = client.get_stats()
            print(stats)
            # {'total_requests': 100, 'success_requests': 98, ...}
        """
        return self._stats.snapshot()

    def reset_stats(self) -> None:
        """重置统计计数器"""
        self._stats = _Stats()
