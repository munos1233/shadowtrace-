# ShadowTrace Core 支持范围与适配器入门

当前以独立单站点为部署单位。首次接入建议只读，使用签名业务审计或一个经审查的外部扩展。内置演示可在离线测试数据上运行。上线判断应以站点实测为准。

## 能力与依赖

| 能力 | 可用条件 | 边界与验收 |
| --- | --- | --- |
| 开发演示 | [开发 Compose](../infra/docker-compose.yml) 提供模拟 XDR、PostgreSQL、Redis、API 和前端。按[快速开始](../README.md)导入种子 | 仅用于隔离开发环境。模拟回执不能证明真实系统执行成功。生产保持模拟关闭 |
| 签名审计 | 站点默认 `trusted_audit`。配置[签发授权](../infra/production.md)后接收账号、业务读取、上传和修订 | 未安装授权表时入口不可用。提交返回 202 仅确认入库。另验成案、迟到更正、撤回和历史。异常登录依赖上游判定，接收凭据不能单独证明上传内容来自特定读取 |
| 平台轮询 | SDK v1 扩展、精确版本、固定产品与组织及连接器。定时轮询需要 Beat 和处理 ingestion 队列的 worker | 一套实例选择一个外部扩展，可与签名审计并用。缺少发行包、重复入口或版本不符应拒绝加载。分别验证重放、分页、空尾页和重启 |
| 主动补证 | 每类查询都要有独立注册并授权的实际工具及可用数据源 | 能读来源对象不代表能查询登录、文件或网络活动。原版生产配置可能没有任何主动查询实现。固定查询兼容通道的默认截止日为 2026-12-31（UTC），次日起即使白名单内的请求也会被拒绝。离线关联和历史试算不调用该通道。即使界面显示完整调查，也要验证每项必需查询的成功结果和证据引用。失败时保留缺口，不得回退到模拟成功 |
| 模型研判 | 开发可用 Mock。生产需配置站点模型、价格、预算和可访问的服务，按[研判准入](SOC_CORE_CASE_REVIEW_BATCH_TWO.md)验收 | 验证未知价格、超时、证据修订和重复请求。自动调查默认关闭。案件模型复核只读，模型建议不授予执行权限 |
| 实体处置 | 默认 `disabled`。另需独立扩展、站点操作清单、健康观测、幂等查单、效果读回及人工审批 | 暂建议只在隔离环境验证写入。至少确认草案到派送之间发生证据变化会阻止旧动作，失联后先查单。不能仅凭操作目录或已配置 HTTP 地址开放写入 |
| 效果读回与事件写回 | 实体效果和来源事件状态由适配器分别提供可核验证据 | 受理、实体生效、来源确认和案件办结分别记录。无结果时保持未确认，核对作业、动作、大屏口径和迟到回执。实体处置成功不直接关闭事件 |

开发环境仅在启用模拟、来源与处置均为模拟、模型及工具均为 mock 且固定查询开关开启时，使用独立的单次查询授权。事件派生的租户、连接器和来源对象必须与查询上下文一致。每项固定查询仅授权一个可用的只读工具，有效期 60 秒，保留调用预算、审计与结果校验。授权或投影失败时保留缺口。此路径不用于生产，也不延长旧通道的截止日。

平台适配器在服务进程内运行。不要安装未经审查的扩展。多个组织共享统计视图、按设备控制案件访问、异地登录自主判定以及任意规模持续负载均需要额外验收。请勿仅依据演示结果对外声明已支持这些场景。

## 使用当前检出的 SDK

公开导入点为 `from app.adapters import sdk`，由[后端项目](../backend/pyproject.toml)提供。SDK 与 Core 一起安装。开发时可在独立检出根目录使用下面的命令，不需要从公共包索引另找同名 SDK。

```bash
(cd backend && uv sync --frozen --extra dev)
```

下例使用[离线构造器](../backend/tests/unit/fixtures/package_adapter.py)把 [PortLab 样例](../backend/tests/unit/fixtures/portlab.py)打成独立 wheel，安装到临时目录，再通过发行包元数据加载其入口。当前检出的后端提供 SDK 类型。样例只返回合成对象，不访问平台、不连接数据库、不发出处置。执行前请确保终端未加载站点配置。

```bash
backend/.venv/bin/python -I -B - <<'PY'
import subprocess
import sys
from importlib import metadata
from pathlib import Path
from tempfile import TemporaryDirectory

backend = Path("backend").resolve()
builder = backend / "tests/unit/fixtures/package_adapter.py"
with TemporaryDirectory(prefix="core-sdk-") as directory:
    root = Path(directory)
    target = root / "site"
    subprocess.run([sys.executable, "-I", "-B", str(builder), str(root)], check=True)
    wheel, = root.glob("*.whl")
    subprocess.run(
        ["uv", "pip", "install", "--offline", "--no-index", "--no-deps",
         "--target", str(target), str(wheel)],
        check=True,
    )
    sys.path[:0] = [str(backend), str(target)]
    from app.adapters import sdk

    package = metadata.distribution("shadowtrace-adapter-portlab")
    assert package.version == "1.0.0"
    entry, = package.entry_points.select(group=sdk.ENTRY_POINT, name="portlab")
    scope = sdk.AdapterScope("portlab", "lab", "lab-main")
    plugin = entry.load()(scope)
    assert isinstance(plugin, sdk.AdapterV1) and plugin.api_version == sdk.SDK_VERSION
    assert plugin.scope == scope
    print("SDK_OK", plugin.display_name, package.version)
PY
```

预期末行是 `SDK_OK PortLab 1.0.0`。构造器的命令行入口使用 `register_smoke`，仅供测试。编写自己的扩展时，按[独立发行包示例](SOC_CORE_ADAPTER_BATCH_ONE.md)定义 `shadowtrace.adapters.v1` 入口、真实的构造函数与来源能力，维护独立依赖锁。扩展不应导入 Core 私有服务或测试夹具。对照[机器可读契约](../contracts/adapters/v1.json)和[加载检查](../backend/app/adapters/extension.py)核对版本与范围。

## 兼容性回归与升级

从仓库根运行 `make ci-test`，它创建独立数据库和 Redis。下表给出 Core 回归套件中的相关用例。套件内置合成来源，第三方适配器应复用这些场景，在各自测试环境另验真实实现。

| 回归场景 | 用例 |
| --- | --- |
| 独立安装、入口唯一性、版本和站点范围 | [Adapter SDK](../backend/tests/unit/test_adapter_sdk.py) · [生产站点](../backend/tests/unit/test_production_adapter.py) |
| 主体身份、修订、旧页回放和撤回 | [跨来源关联](../backend/tests/unit/test_sdk_correlation.py) · [身份兼容](../backend/tests/unit/test_platform_identity.py) |
| 事件准入、只读案件复核和证据变化 | [自动准入](../backend/tests/unit/test_auto_admission.py) · [案件复核](../backend/tests/unit/test_incident_review.py) |
| 审批、重启、重放、独立读回 | [出站](../backend/tests/unit/test_sdk_outbound.py) · [作业恢复](../backend/tests/unit/test_execution_recovery.py) |

当前维护对象为 `core` 发行线和随该版交付的 SDK v1。每次升级按同一候选提交核验契约、发布清单与迁移头。扩展发行版本、SDK 版本、消息格式、平台身份版本和事件修订号分别管理。未公布旧版长期支持、固定弃用周期或对任意组合的兼容承诺。对每次有破坏性的变更，应在变更记录里列出影响版本、迁移步骤和旧数据处置办法。

1. 记录现有 Core 提交、发行摘要、前后端镜像 ID、扩展名与精确版本、数据迁移头及在途命令。升级前冻结新写入，保留未决操作和读回依据。
2. 用独立空库和备份恢复副本分开验证。不要把平台产品的库直接交给 Core 迁移。运行[贡献指南](../CONTRIBUTING.md)中的发行门禁，再对实际派生镜像补做站点验收。通用门禁中的 PortLab 不能代替真实扩展。
3. 迁移服务、API、worker 与 Beat 使用同一份已核验后端，前端使用配套版本。先验证只读入库与撤回，再核对未决命令。回退时按[部署与恢复手册](../infra/production.md)恢复匹配版本的应用和数据，外部已经受理的命令继续查单。

升级至 0084 时，按[事件修订与历史数据核对](CORE_EVENT_PUBLICATION.md)逐租户核对当前主来源、冲突和已跳过的调查，并重新预览缺少证据绑定的未发申请。

## 受理后的效果读回和历史核账

外部实体命令的受理时间以本机发件箱首次记录为准。轮询、重启和执行租约续期不延后时限。在生产站点的 Compose 环境文件中配置 `ENTITY_EFFECT_TIMEOUT_SECONDS`，默认 900 秒，允许 1 至 604800 秒。需要后台消费进程持续运行。超期在一次轮询选中该动作时判定，时限不承诺精确到秒。

| 可检查的事实 | 界面与数据库结果 |
|---|---|
| 仅收到受理回执 | 事件详情记录受理时间。不能推定执行成功、效果已验证或事件终态已写回 |
| 等待效果超期 | 动作和作业转为 `unknown`，进入审批中心的“超期效果复核”列表。按所属租户分页查询 `GET /api/v1/actions/effect-review`，可选 `event_id` 过滤。核对供应商作业编号及目标。后台继续独立读回，禁止按租约重发，手工裁决不能取代这条读回 |
| 迟到且已核实的观察 | 在同一事务记录目标结果、动作和作业成功以及 `verified`，移出复核队列。重复观察不能产生第二次成功。来源写回仍按独立确认计算，不自动关单 |

适配器不在线或版本、外部编号、目标不一致时，不应通过人工伪造读回。核对站点、动作、作业和外部记录，修复原适配器后再查单。验证见[人工动作超期与历史核账回放](../backend/tests/unit/test_action_outcomes.py)。

旧版本中已经独立验证成功但效果字段为空的动作，使用[历史核账工具](../backend/app/db/backfill_action_effects.py)。先备份，在一致的站点版本和独立升级库中显式设置 `DATABASE_URL` 以及该站点原 SDK 产品、租户、连接器和版本。进入 backend 目录，先只读核查一页。需要修复时，以同样的筛选范围加 `--apply`，按返回的 `next_after` 继续逐页核对。

```bash
python -m app.db.backfill_action_effects --limit 100
python -m app.db.backfill_action_effects --limit 100 --apply
```

`eligible` 表示可补，`repaired` 表示已补，`insufficient_evidence` 需人工核实。下一页用 `--after` 传入上一页的 `next_after` 字符串，直至返回 null。每次最多 500 条。只使用数据库归档的同一工作项、当前有效命令、受理回执、外部编号、目标和观测版本，保留已有否定结论。工具不调用执行方或重放命令。

签名审计规则升级时，按[签名审计关联与存量案件修订](CORE_CORRELATION_REVISIONS.md)逐租户试算，核对旧复核失效和冲突后再发布。
