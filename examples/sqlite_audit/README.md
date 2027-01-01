# SQLite 审计快照只读适配器

这个 SDK v1 示例演示如何从单独发布的本地 SQLite 快照接入账号异常事件，按事件、账号和时间窗查询登录、文件访问记录。数据只由快照发布方生成。扩展仅依赖 Python 3.11+ 的标准库与宿主提供的 `app.adapters.sdk`。独立 wheel 包含读取代码、入口元数据和 MIT 许可，演示造数脚本留在包外。

## 离线复现

在已准备后端开发环境的 Core 仓库根目录运行。此例仅在临时目录安装扩展并新建一个演示文件，不需要站点凭据、网络或 PostgreSQL。

```bash
backend/.venv/bin/python -I -B - <<'PY'
import asyncio
import os
import runpy
import subprocess
import sys
from importlib import metadata
from pathlib import Path
from tempfile import TemporaryDirectory

async def run():
    source = Path("examples/sqlite_audit").resolve()
    with TemporaryDirectory(prefix="st-sqlite-") as tmp:
        dest = Path(tmp) / "site"
        subprocess.run(
            ["uv","pip","install","--offline","--no-index","--no-deps",
             "--python",sys.executable,"--target",str(dest),str(source)],
            check=True, cwd=tmp
        )
        path = runpy.run_path(str(source / "demo_snapshot.py"))["create_snapshot"](tmp)
        os.environ["ST_SQLITE_AUDIT_PATH"] = str(path)
        sys.path[:0] = [str(Path("backend").resolve()), str(dest)]
        from app.adapters import sdk
        package = metadata.distribution("shadowtrace-adapter-sqlite-audit")
        entry, = package.entry_points.select(group=sdk.ENTRY_POINT, name="sqlite_audit")
        scope = sdk.AdapterScope("sqlite_audit", "lab", "audit-main")
        plugin = entry.load()(scope)
        assert await plugin.source.health_check() == sdk.ConnectorStatus.ONLINE
        page = await plugin.source.list_objects(plugin.object_kinds)
        item, = page.items
        print("SQLITE_SDK_OK", package.version, item.reference.source_object_id)

asyncio.run(run())
PY
```

末行应为 `SQLITE_SDK_OK 1.0.0 case-1`。完整跨组件测试见 [test_sqlite_audit_site.py](../../backend/tests/unit/test_sqlite_audit_site.py)。在仓库根使用 `make ci-test` 新建隔离的 PostgreSQL 和 Redis 跑全套测试。测试走生产配置、SDK 包发现、入库重放、逐事件授权、只读补证和证据归档。数据库独占锁触发真实读取超时，移走测试文件后不能创建空库代替。陈旧快照保留证据引用和缺口。

## 站点约定

| 配置 | 示例值 |
| --- | --- |
| `SOC_SOURCE_MODE` | `adapter` |
| `SOC_ADAPTER_NAME` | `sqlite_audit` |
| `SOC_ADAPTER_VERSION` | `1.0.0` |
| `SOC_ADAPTER_TENANT` | `lab` |
| `SOC_ADAPTER_CONNECTOR` | `audit-main` |
| `SOC_INGESTION_SCHEDULER_ENABLED` | `true` |
| 后端进程环境中的 `ST_SQLITE_AUDIT_PATH` | `/srv/audit/snapshot.sqlite` |

按[部署指南](../../infra/production.md)为各后端角色使用同一已核验派生镜像，预装精确版本的 wheel。将受信的本地快照目录只读挂载到相同位置，通过站点运行配置指定绝对文件路径。生产基础镜像不预装此示例。保持模拟、兼容查询、自动响应、外发及写回关闭，按组织配置设备授权。仅展示 `query_account_login`、`query_file_access`，无处置操作。使用另一来源产品时请配置新的独立站点。

- 以 [demo_snapshot.py](demo_snapshot.py) 的 `SCHEMA` 定义为准。租户和连接器内事件 ID、证据 ID 各自稳定，事件与账号绑定不可复用。每条观察中 `fact`、`outcome` 对登录分别是 IP、结果，对文件分别是文件名、操作。只发布允许分析的最小字段。所有时间为 UTC Unix 微秒，`feed.synced_us` 是该范围最后完整同步时间。事件变更推进 `updated_us`，新发布记录不得倒填至已提交水位以前。
- 仅支持由可信发布者生成、完成事务且无 WAL 依赖的普通数据库文件。用新 generation（32 位小写十六进制）原子替换文件。保持目录由发布者独占写入。扫描期间换代会使旧游标失效，Core 从已提交进度重扫。仅删除快照行不能撤回已发布事件。涉及撤回应使用支持修订和撤回协议的数据源。
- 读取通过 SQLite `mode=ro` 和 `query_only` 约束。异步读取使用后台线程，锁等待上限 250 毫秒，长 SQL 另由进度回调检查 1 秒预算。固定补证按请求最多读 200 条，超额明确标记不完整。陈旧、缺源及超时均不作为查全成功。各进程独立缓存连接状态，首次无观测时返回未知，后台探测后再复核。上线前需在各进程确认健康及必需查询。
- 演示数据为合成记录。本地站点回放无法证明外部厂商源的可用性、权限配置或现场时延。更换扩展版本前，先按[兼容性回归与升级](../../docs/CORE_SUPPORT.md)核对契约、已提交水位和未决作业。
