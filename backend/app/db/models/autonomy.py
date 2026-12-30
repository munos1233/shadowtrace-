"""自治任务、租户熔断状态与不可覆盖的操作记录。"""

from datetime import datetime
from typing import Any

from sqlalchemy import DateTime, Index, String, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.models.base import Base


class FleetState(Base):
    __tablename__ = "fleet_state"
    tenant: Mapped[str] = mapped_column(String, primary_key=True)
    generation: Mapped[int] = mapped_column(default=1, server_default="1")
    reason: Mapped[str] = mapped_column(default="", server_default="")
    changed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class FleetAudit(Base):
    __tablename__ = "fleet_audit"
    __table_args__ = (Index("ix_fleet_window", "tenant", "generation", "kind", "stamp"),)
    key: Mapped[str] = mapped_column(primary_key=True)
    tenant: Mapped[str]
    generation: Mapped[int]
    kind: Mapped[str]
    device: Mapped[str]
    actor: Mapped[str]
    detail: Mapped[str]
    stamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.clock_timestamp()
    )


class AutonomyWork(Base):
    __tablename__ = "autonomy_work"
    __table_args__ = (
        Index("ix_autonomy_ready", "state", "due"),
        Index("ix_autonomy_event", "event_id"),
    )
    key: Mapped[str] = mapped_column(primary_key=True)
    event_id: Mapped[str]
    kind: Mapped[str]
    state: Mapped[str] = mapped_column(default="ready")
    data: Mapped[dict[str, Any]] = mapped_column(JSONB)
    due: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
