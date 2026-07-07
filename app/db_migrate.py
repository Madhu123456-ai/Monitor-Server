"""Lightweight SQLite migrations for new columns."""

from sqlalchemy import inspect, text

from app import db


NEW_SERVER_COLUMNS = {
    "os_type": "VARCHAR(30) DEFAULT 'auto'",
    "control_panel": "VARCHAR(30) DEFAULT 'auto'",
    "ssh_auth_type": "VARCHAR(20) DEFAULT 'key'",
}


def run_migrations():
    inspector = inspect(db.engine)
    if "servers" not in inspector.get_table_names():
        return
    existing = {c["name"] for c in inspector.get_columns("servers")}
    for col, typedef in NEW_SERVER_COLUMNS.items():
        if col not in existing:
            db.session.execute(text(f"ALTER TABLE servers ADD COLUMN {col} {typedef}"))
    db.session.commit()
