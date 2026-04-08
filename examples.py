"""
DGS 4.0 API 使用示例
====================
覆盖全部接口，包含高并发批量场景。

运行前请先安装依赖：
    pip install aiohttp tenacity

运行方式：
    python examples.py
"""

import asyncio
import json
import logging

from dgs_client import DGSClient

# 调试时可改为 logging.DEBUG 查看每次请求详情
logging.basicConfig(level=logging.INFO)

# ============================================================
# 通用配置（按实际环境修改）
# ============================================================
BASE_URL = "http://localhost:8080"
ACCOUNT = "sgy1"
PASSWORD = "your_password"   # 明文即可，客户端自动转 MD5


# ============================================================
# 示例 1：授权检测
# ============================================================
async def demo_check_license():
    print("\n" + "=" * 60)
    print("示例 1：iim 授权检测")
    print("=" * 60)

    async with DGSClient(base_url=BASE_URL) as client:
        resp = await client.check_license()
        print(f"结果: {resp}")
        print(f"原始响应: {json.dumps(resp.raw, ensure_ascii=False, indent=2)}")
        if not resp.success:
            print("⚠️  授权验证失败，后续接口将无法使用！")


# ============================================================
# 示例 2：单文件加密
# ============================================================
async def demo_single_encrypt():
    print("\n" + "=" * 60)
    print("示例 2：单文件加密")
    print("=" * 60)

    async with DGSClient(base_url=BASE_URL) as client:
        resp = await client.encrypt(
            account=ACCOUNT,
            psd=PASSWORD,
            src_file=r"d:\test.doc",
            dst_file=r"d:\enc\test.doc",
        )
        print(f"结果: {resp}")
        if resp.success:
            print("✅ 加密成功")
        else:
            print(f"❌ 加密失败: {resp.message}")


# ============================================================
# 示例 3：多文件加密
# ============================================================
async def demo_multi_encrypt():
    print("\n" + "=" * 60)
    print("示例 3：多文件加密（* 分隔）")
    print("=" * 60)

    async with DGSClient(base_url=BASE_URL) as client:
        resp = await client.encrypt(
            account=ACCOUNT,
            psd=PASSWORD,
            src_file=r"d:\明文1.doc*d:\明文2.doc",
            dst_file=r"d:\enc",          # 多文件只传目录
        )
        print(f"结果: {resp}")


# ============================================================
# 示例 4：解密（带解密槽）
# ============================================================
async def demo_decrypt():
    print("\n" + "=" * 60)
    print("示例 4：文件解密")
    print("=" * 60)

    async with DGSClient(base_url=BASE_URL) as client:
        # 单文件解密，不传解密槽
        resp = await client.decrypt(
            account=ACCOUNT,
            psd=PASSWORD,
            src_file=r"d:\enc\test.doc",
            dst_file=r"d:\plain\test.doc",
        )
        print(f"单文件解密: {resp}")

        # 多文件 + 指定解密槽
        resp2 = await client.decrypt(
            account=ACCOUNT,
            psd=PASSWORD,
            src_file=r"d:\enc\1.doc*d:\enc\2.doc",
            dst_file=r"d:\plain",
            internal_identifier="dept_rd",
        )
        print(f"多文件解密: {resp2}")


# ============================================================
# 示例 5：密文判断
# ============================================================
async def demo_is_encrypt():
    print("\n" + "=" * 60)
    print("示例 5：密文判断")
    print("=" * 60)

    async with DGSClient(base_url=BASE_URL) as client:
        resp = await client.is_encrypt(
            src_file=r"d:\test.doc",
            sys_name="OA",
            serial_number="REQ-20260408-001",
        )
        print(f"结果: {resp}")
        if resp.success:
            is_enc = resp.raw.get("isEncrypt", False)
            print(f"文件状态: {'🔒 密文' if is_enc else '📄 明文'}")


# ============================================================
# 示例 6：密级转换
# ============================================================
async def demo_secret_change():
    print("\n" + "=" * 60)
    print("示例 6：密级转换（加密槽变更）")
    print("=" * 60)

    async with DGSClient(base_url=BASE_URL) as client:
        resp = await client.secret_change(
            account=ACCOUNT,
            psd=PASSWORD,
            src_file=r"d:\enc\report.doc",
            internal_identifier_old="dept_a",
            internal_identifier_new="dept_b",
        )
        print(f"结果: {resp}")


# ============================================================
# 示例 7：外发加密
# ============================================================
async def demo_fd_encrypt():
    print("\n" + "=" * 60)
    print("示例 7：外发加密")
    print("=" * 60)

    async with DGSClient(base_url=BASE_URL) as client:
        resp = await client.fd_encrypt(
            account=ACCOUNT,
            src_file=r"\\202.119.11.191\share\sgy\中国.txt",
            dst_file=r"\\202.119.11.191\share\sgy\外发加密.docx",
            can_print=True,
            can_modify=False,
            restrict_by_time=3,       # 3 天有效
            restrict_by_counts=5,     # 最多打开 5 次
        )
        print(f"结果: {resp}")


# ============================================================
# 示例 8：高并发批量加密（含统计输出）
# ============================================================
async def demo_batch_encrypt():
    print("\n" + "=" * 60)
    print("示例 8：高并发批量加密（50 个文件，并发 20，QPS=30）")
    print("=" * 60)

    # 构造 50 个虚拟任务
    tasks = [
        {
            "account": ACCOUNT,
            "psd": PASSWORD,
            "src_file": rf"d:\docs\file_{i:03d}.doc",
            "dst_file": rf"d:\enc\file_{i:03d}.doc",
        }
        for i in range(50)
    ]

    # qps=30 启用令牌桶限流；connector_limit=50 连接池上限
    async with DGSClient(
        base_url=BASE_URL,
        qps=30,
        connector_limit=50,
        timeout=60,
        max_retries=3,
    ) as client:
        results = await client.batch_encrypt(tasks, concurrency=20)

        ok_count = sum(1 for r in results if r.success)
        fail_count = len(results) - ok_count
        avg_lat = (
            sum(r.latency_ms for r in results) / len(results) if results else 0
        )

        print(f"\n📊 批量加密完成:")
        print(f"   总数   : {len(results)}")
        print(f"   成功   : {ok_count}")
        print(f"   失败   : {fail_count}")
        print(f"   平均延迟: {avg_lat:.1f} ms")

        # 打印客户端内置统计
        stats = client.get_stats()
        print(f"\n📈 客户端统计快照:")
        print(json.dumps(stats, ensure_ascii=False, indent=2))

        # 打印失败详情（最多 5 条）
        failed = [(i, r) for i, r in enumerate(results) if not r.success]
        if failed:
            print(f"\n⚠️  失败任务（前 5 条）:")
            for idx, r in failed[:5]:
                print(f"   任务 #{idx}: {r.message} (HTTP {r.http_status})")


# ============================================================
# 示例 9：混合并发——同时加密 + 解密 + 密文判断
# ============================================================
async def demo_mixed_concurrency():
    print("\n" + "=" * 60)
    print("示例 9：混合并发（encrypt + decrypt + is_encrypt 同时执行）")
    print("=" * 60)

    async with DGSClient(base_url=BASE_URL, qps=50, connector_limit=100) as client:
        enc_tasks = [
            client.encrypt(ACCOUNT, PASSWORD, rf"d:\src\{i}.doc", rf"d:\enc\{i}.doc")
            for i in range(10)
        ]
        dec_tasks = [
            client.decrypt(ACCOUNT, PASSWORD, rf"d:\enc\{i}.doc", rf"d:\plain\{i}.doc")
            for i in range(10)
        ]
        check_tasks = [
            client.is_encrypt(rf"d:\files\{i}.doc")
            for i in range(10)
        ]

        all_results = await asyncio.gather(
            *enc_tasks, *dec_tasks, *check_tasks,
            return_exceptions=True,
        )

        print(f"所有任务完成，共 {len(all_results)} 个结果")
        stats = client.get_stats()
        print("统计:", json.dumps(stats, ensure_ascii=False, indent=2))


# ============================================================
# 示例 10：错误处理与日志
# ============================================================
async def demo_error_handling():
    print("\n" + "=" * 60)
    print("示例 10：错误处理演示")
    print("=" * 60)

    async with DGSClient(base_url=BASE_URL, max_retries=2, timeout=10) as client:
        # 测试账号错误
        resp = await client.encrypt(
            account="wrong_account",
            psd="wrong_password",
            src_file=r"d:\test.doc",
            dst_file=r"d:\enc\test.doc",
        )
        if not resp.success:
            print(f"❌ 预期错误: {resp.message}")

        # 测试源文件不存在
        resp2 = await client.encrypt(
            account=ACCOUNT,
            psd=PASSWORD,
            src_file=r"d:\nonexistent.doc",
            dst_file=r"d:\enc\nonexistent.doc",
        )
        if not resp2.success:
            print(f"❌ 文件不存在错误: {resp2.message}")
            print(f"   retcode: {resp2.raw.get('retcode')}")

        # 查看错误统计
        stats = client.get_stats()
        print(f"\n错误分布: {stats['error_counter']}")


# ============================================================
# 主入口
# ============================================================
async def main():
    # 按需取消注释以运行对应示例
    await demo_check_license()
    await demo_single_encrypt()
    await demo_multi_encrypt()
    await demo_decrypt()
    await demo_is_encrypt()
    await demo_secret_change()
    await demo_fd_encrypt()
    await demo_batch_encrypt()
    await demo_mixed_concurrency()
    await demo_error_handling()


if __name__ == "__main__":
    asyncio.run(main())
