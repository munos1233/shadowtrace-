"""单条 outbox 投递。标准输入一条已提交的 JSON，标准输出只写匹配的入库确认。"""

import argparse
import asyncio
import json
import sys
from pathlib import Path

from .contract import MAX_BODY
from .producer import AuditExporter, ExportFailure, load_config, parse_event


async def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--ca", type=Path)
    args = parser.parse_args()
    try:
        event = parse_event(sys.stdin.buffer.read(MAX_BODY + 1))
        async with AuditExporter(load_config(args.config), args.ca) as exporter:
            ack = await exporter.send(event)
    except ExportFailure as exc:
        print(str(exc), file=sys.stderr)
        return 75 if exc.retryable else 65
    except (ValueError, OSError, RecursionError):
        print("签发配置、证书或业务记录无效", file=sys.stderr)
        return 65
    print(json.dumps(ack))
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
