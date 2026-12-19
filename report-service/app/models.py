"""SQLAlchemy ORM models for report-service."""

import uuid
from datetime import datetime, timezone
from sqlalchemy import BigInteger, Boolean, DateTime, Float, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.types import TypeDecorator


class CompatUUID(TypeDecorator):
    """Stores native UUID on PostgreSQL (matching db/init.sql) and String(36) on SQLite."""

    impl = String(36)
    cache_ok = True

    def load_dialect_impl(self, dialect):
        if dialect.name == "postgresql":
            return dialect.type_descriptor(PG_UUID(as_uuid=False))
        return dialect.type_descriptor(String(36))

    def process_bind_param(self, value, _dialect):
        return None if value is None else str(value)

    def process_result_value(self, value, _dialect):
        return None if value is None else str(value)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(CompatUUID(), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(CompatUUID(), nullable=False, index=True)
    github_user_id: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    repo_full_name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    repo_url: Mapped[str] = mapped_column(Text, nullable=False)
    commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(32), default="queued", nullable=False)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    dependency_scan_status: Mapped[str] = mapped_column(String(32), default="ok", nullable=False)
    dependency_scan_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    has_security_access: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_cached_hit: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    rules_version: Mapped[str] = mapped_column(String(32), default="v1", nullable=False)
    profile_health_batch_id: Mapped[str | None] = mapped_column(CompatUUID(), nullable=True, index=True)
    summary_counts: Mapped[dict] = mapped_column(
        JSON, default=lambda: {"critical": 0, "high": 0, "medium": 0, "low": 0}
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(CompatUUID(), primary_key=True, default=lambda: str(uuid.uuid4()))
    scan_id: Mapped[str] = mapped_column(CompatUUID(), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    fingerprint: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    scanners: Mapped[list] = mapped_column(JSON, default=list)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    is_security: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    rule_id: Mapped[str] = mapped_column(String(255), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    file_path: Mapped[str] = mapped_column(Text, nullable=False)
    start_line: Mapped[int] = mapped_column(Integer, nullable=False)
    end_line: Mapped[int] = mapped_column(Integer, nullable=False)
    snippet: Mapped[str] = mapped_column(Text, nullable=False)
    redacted_secret_preview: Mapped[str | None] = mapped_column(Text, nullable=True)
    cwe: Mapped[str | None] = mapped_column(String(64), nullable=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    scanner_message: Mapped[str] = mapped_column(Text, nullable=False)

    ai_status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False)
    is_real_bug: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    ai_severity: Mapped[str | None] = mapped_column(String(16), nullable=True)
    explanation: Mapped[str | None] = mapped_column(Text, nullable=True)
    impact: Mapped[str | None] = mapped_column(Text, nullable=True)
    hint: Mapped[str | None] = mapped_column(Text, nullable=True)
    suggested_fix: Mapped[str | None] = mapped_column(Text, nullable=True)

    not_a_bug: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    not_a_bug_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    recheck_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_recheck_still_detected: Mapped[bool | None] = mapped_column(Boolean, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class ProfileHealthReport(Base):
    __tablename__ = "profile_health_reports"

    id: Mapped[str] = mapped_column(CompatUUID(), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(CompatUUID(), nullable=False, index=True)
    github_user_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="queued", nullable=False)
    repo_list: Mapped[list] = mapped_column(JSON, default=list)
    completed_repos: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_repos: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    aggregate_summary: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
