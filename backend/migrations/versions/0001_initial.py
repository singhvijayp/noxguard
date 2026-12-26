"""Initial schema

Revision ID: 0001
Revises:
"""
from alembic import op
import sqlalchemy as sa

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

SEV = "severity IN ('info', 'low', 'medium', 'high', 'critical')"
OS = "operating_system IN ('windows', 'linux')"


def pk():
    return sa.Column("id", sa.Integer(), primary_key=True)


def col(name, type_, null=False):
    return sa.Column(name, type_, nullable=null)


def ts(name, null=False):
    return col(name, sa.DateTime(timezone=True), null)


def s(length):
    return sa.String(length)


def fk(column, target, ondelete):
    return sa.ForeignKeyConstraint([column], [f"{target}.id"], ondelete=ondelete)


def check(expression, name):
    return sa.CheckConstraint(expression, name=name)


def index(table, *columns, name=None):
    op.create_index(name or f"ix_{table}_{columns[0]}", table, list(columns))


def upgrade() -> None:
    op.create_table(
        "users", pk(),
        col("username", s(64)), col("password_hash", s(255)),
        col("role", s(16)), col("is_active", sa.Boolean()),
        ts("created_at"), ts("updated_at"),
        sa.UniqueConstraint("username"),
        check("role IN ('admin', 'analyst', 'viewer')", "role"),
    )
    op.create_table(
        "agents", sa.Column("id", s(36), primary_key=True),
        col("hostname", s(255)), col("operating_system", s(16)),
        col("ip_address", s(45), True), col("agent_version", s(32)),
        col("api_key_hash", s(64)), col("is_active", sa.Boolean()),
        ts("last_heartbeat_at", True), ts("created_at"), ts("updated_at"),
        sa.UniqueConstraint("api_key_hash"),
        check(OS, "operating_system"),
    )
    op.create_table(
        "events", pk(),
        col("event_id", s(36)), col("agent_id", s(36)),
        ts("timestamp"), ts("received_at"),
        col("hostname", s(255)), col("operating_system", s(16)),
        col("source", s(128)), col("source_event_code", s(32), True),
        col("event_type", s(64)), col("event_category", s(64)),
        col("username", s(255), True), col("source_ip", s(45), True),
        col("destination_ip", s(45), True), col("severity", s(16)),
        col("raw_message", sa.Text()), col("normalized_data", sa.JSON()),
        fk("agent_id", "agents", "RESTRICT"),
        sa.UniqueConstraint("agent_id", "event_id", name="uq_events_agent_event"),
        check(OS, "operating_system"), check(SEV, "severity"),
    )
    index("events", "timestamp")
    index("events", "event_type", "timestamp", name="ix_events_type_time")
    index("events", "source_ip", "timestamp", name="ix_events_source_ip_time")
    index("events", "agent_id", "timestamp", name="ix_events_agent_time")

    op.create_table(
        "detection_rules", pk(),
        col("rule_id", s(64)), col("name", s(128)),
        col("description", sa.Text()), col("severity", s(16)),
        col("enabled", sa.Boolean()), col("threshold", sa.Integer(), True),
        col("window_seconds", sa.Integer(), True),
        col("suppression_seconds", sa.Integer()),
        ts("created_at"), ts("updated_at"),
        sa.UniqueConstraint("rule_id"),
        check(SEV, "severity"),
    )
    op.create_table(
        "incidents", pk(),
        col("title", s(200)), col("description", sa.Text()),
        col("severity", s(16)), col("status", s(16)),
        col("evidence_references", sa.JSON()), col("resolution", sa.Text(), True),
        col("created_by", sa.Integer()), ts("resolved_at", True),
        ts("created_at"), ts("updated_at"),
        fk("created_by", "users", "RESTRICT"),
        check(SEV, "severity"),
        check("status IN ('open', 'investigating', 'resolved', 'closed')", "status"),
    )
    index("incidents", "status")

    op.create_table(
        "alerts", pk(),
        col("rule_id", sa.Integer()), col("agent_id", s(36), True),
        col("incident_id", sa.Integer(), True),
        col("title", s(200)), col("description", sa.Text()),
        col("severity", s(16)), col("status", s(16)),
        col("dedup_key", s(255)), ts("detected_at"),
        col("investigation_notes", sa.Text(), True),
        ts("created_at"), ts("updated_at"),
        fk("rule_id", "detection_rules", "RESTRICT"),
        fk("agent_id", "agents", "RESTRICT"),
        fk("incident_id", "incidents", "SET NULL"),
        check(SEV, "severity"),
        check(
            "status IN ('new', 'acknowledged', 'investigating', "
            "'resolved', 'false_positive')",
            "status",
        ),
    )
    for column in ("rule_id", "agent_id", "incident_id", "severity",
                   "status", "dedup_key", "detected_at"):
        index("alerts", column)

    op.create_table(
        "alert_events",
        sa.Column("alert_id", sa.Integer(), primary_key=True),
        sa.Column("event_id", sa.Integer(), primary_key=True),
        fk("alert_id", "alerts", "CASCADE"),
        fk("event_id", "events", "RESTRICT"),
    )
    index("alert_events", "event_id")

    op.create_table(
        "incident_notes", pk(),
        col("incident_id", sa.Integer()), col("author_id", sa.Integer()),
        col("body", sa.Text()), ts("created_at"),
        fk("incident_id", "incidents", "CASCADE"),
        fk("author_id", "users", "RESTRICT"),
    )
    index("incident_notes", "incident_id")

    op.create_table(
        "audit_logs", pk(),
        col("user_id", sa.Integer(), True), col("action", s(64)),
        col("target_type", s(64)), col("target_id", s(64)),
        col("details", sa.JSON()), ts("created_at"),
        fk("user_id", "users", "RESTRICT"),
    )
    index("audit_logs", "user_id")
    index("audit_logs", "created_at")


def downgrade() -> None:
    for table in ("audit_logs", "incident_notes", "alert_events", "alerts",
                  "incidents", "detection_rules", "events", "agents", "users"):
        op.drop_table(table)
