"""按当前检测口径解释旧签发记录。仅更新内存副本，保留原观察哈希和版本历史。"""

from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import models as orm
from app.ingestion.audit_sources import AUDIT_PRODUCTS, audit_entity_refs, project_audit_source


async def interpret(db: AsyncSession, observations: list[Any]) -> list[Any]:
    pending = [
        (i, o)
        for i, o in enumerate(observations)
        if o.source_ref.source_product in AUDIT_PRODUCTS
        and o.source_ref.source_object_type == "trusted-audit-v1"
        and o.source_ref.source_kind == "log"
        and o.source_ref.connector_id.startswith("ta-")
        and o.provenance.source_record_id.startswith("audit-")
        and o.normalized_attributes.get("audit_issuer")
        and (
            not o.normalized_attributes.get("behavior_policy")
            or o.normalized_attributes.get("behavior_policy") == 1
            and o.normalized_attributes.get("audit_exception")
            in ("authorized_backup", "software_upgrade", "permission_revocation")
        )
    ]
    for offset in range(0, len(pending), 512):
        page = pending[offset : offset + 512]
        source = orm.SourceObject
        rows = {
            s.source_record_id: s
            for s in await db.scalars(
                select(source).where(
                    source.source_record_id.in_([o.provenance.source_record_id for _, o in page])
                )
            )
        }
        for index, old in page:
            row = rows.get(old.provenance.source_record_id)
            ref = old.source_ref
            if (
                not row
                or row.source_tenant_id != old.source_tenant_id
                or row.current_state_version != ref.source_revision
                or any(
                    getattr(row, k) != getattr(ref, k)
                    for k in (
                        "source_product",
                        "source_kind",
                        "source_object_type",
                        "connector_id",
                        "source_object_id",
                    )
                )
                or row.normalized.get("audit_issuer") != old.normalized_attributes["audit_issuer"]
            ):
                continue
            attrs = project_audit_source(row.source_product, row.normalized, verified=True)
            if any(
                attrs.get(k) != old.normalized_attributes.get(k)
                for k in (
                    "account_id",
                    "session_id",
                    "session_instance",
                    "audit_realm",
                    "trusted_device_fingerprint",
                )
            ):
                continue
            observations[index] = old.model_copy(
                update=dict(
                    action=attrs.get("action"),
                    category=attrs.get("category"),
                    normalized_attributes=attrs,
                    entity_refs=audit_entity_refs(attrs),
                )
            )
    return observations
