"""按租户、设备、来源版本和入库时段预览或修复探针行为投影。时间区间左闭右开。"""

from __future__ import annotations

import argparse
import asyncio
import json

from app.db.session import dispose_session_provider, get_session_factory
from app.services.probe_projection_repair import RepairScope, repair_batch


async def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("tenant", "connector", "schema-version", "since", "until"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--revision", type=int, required=True)
    parser.add_argument("--product", default="ohos_edr_probe")
    parser.add_argument("--event")
    parser.add_argument("--after")
    parser.add_argument("--limit", type=int, default=64)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--unmapped", action="store_true", help="仅列出尚无动作映射的来源")
    mode.add_argument("--apply", help="执行与预览摘要完全一致的一批")
    args = vars(parser.parse_args())
    apply = args.pop("apply")
    try:
        scope = RepairScope.model_validate(args)
        result = await repair_batch(get_session_factory(), scope, apply=apply)
        print(json.dumps(result, ensure_ascii=False))
    except ValueError as exc:
        parser.error(str(exc))
    finally:
        await dispose_session_provider()


if __name__ == "__main__":
    asyncio.run(main())
