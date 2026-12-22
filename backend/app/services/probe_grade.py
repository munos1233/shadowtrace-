"""在事件详情按冻结来源回读解释，不写回原事件、审批和处置。"""

from sqlalchemy import case, select

from app.db import models as orm
from app.ingestion.probe_signals import interpret


async def grade_for_event(factory, event_id, ref, original):
    if not factory or not ref or ref.source_product not in ("ohos_probe", "ohos_edr_probe"):
        return None
    source = orm.SourceObject
    link = orm.SourceEventLink
    async with factory() as db:
        frame = await db.scalar(
            select(
                case(
                    (
                        source.normalized["exec_revision"].astext.is_not(None),
                        source.normalized[("attributes", "raw_alert_snapshot")],
                    ),
                    else_=source.raw_payload,
                )
            )
            .join(link, link.source_record_id == source.source_record_id)
            .where(
                link.event_id == event_id,
                source.source_tenant_id == ref.source_tenant_id,
                source.connector_id == ref.connector_id,
                source.source_product == ref.source_product,
                source.source_kind == getattr(ref.source_kind, "value", ref.source_kind),
                source.source_object_id == ref.source_object_id,
            )
        )
    return interpret(frame, original)
