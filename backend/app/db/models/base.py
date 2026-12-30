"""Shared SQLAlchemy base and common column types for ORM submodules."""

from __future__ import annotations

from sqlalchemy import DateTime

from app.db.base import Base

# timezone-aware timestamp used across every table.
_TS = DateTime(timezone=True)

__all__ = ["_TS", "Base"]
