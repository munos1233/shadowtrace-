"""可中断、可续跑的文件活动历史补算。默认不调用模型、不重发动作。"""

from __future__ import annotations

import argparse
import asyncio

from app.db.session import get_session_factory
from app.services.file_activity_case import backfill_batch


async def run(tenant_id: str, device_id: str, *, limit: int, rounds: int) -> None:
    factory = get_session_factory()
    for _ in range(rounds):
        async with factory() as session, session.begin():
            result = await backfill_batch(
                session, tenant_id=tenant_id, device_id=device_id, limit=limit
            )
        print(
            f"{device_id} processed={result['processed']} changed={result['changed']} "
            f"done={result['done']} cursor={result['cursor_observation_id']}"
        )
        if result["done"]:
            return


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--device", required=True)
    parser.add_argument("--limit", type=int, default=500)
    parser.add_argument("--rounds", type=int, default=1000)
    args = parser.parse_args()
    asyncio.run(run(args.tenant, args.device, limit=args.limit, rounds=args.rounds))


if __name__ == "__main__":
    main()
