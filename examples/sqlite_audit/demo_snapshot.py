"""只创建新的独立演示快照。此文件不打入扩展 wheel。"""

import os
import sqlite3
import tempfile
import time
from contextlib import closing
from pathlib import Path
from uuid import uuid4

SCHEMA = """
PRAGMA user_version=1;
CREATE TABLE feed(
    tenant TEXT NOT NULL, connector TEXT NOT NULL, generation TEXT NOT NULL,
    synced_us INTEGER NOT NULL, PRIMARY KEY(tenant,connector)
);
CREATE TABLE incident(
    seq INTEGER PRIMARY KEY, tenant TEXT NOT NULL, connector TEXT NOT NULL,
    incident_id TEXT NOT NULL, account TEXT NOT NULL, updated_us INTEGER NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('low','medium','high','critical')),
    UNIQUE(tenant,connector,incident_id)
);
CREATE INDEX incident_page ON incident(tenant,connector,updated_us,seq);
CREATE TABLE observation(
    tenant TEXT NOT NULL, connector TEXT NOT NULL, incident_id TEXT NOT NULL,
    account TEXT NOT NULL, tool TEXT NOT NULL, record_id TEXT NOT NULL,
    logged_us INTEGER NOT NULL, fact TEXT NOT NULL, outcome TEXT NOT NULL,
    PRIMARY KEY(tenant,connector,record_id),
    FOREIGN KEY(tenant,connector,incident_id) REFERENCES incident(tenant,connector,incident_id)
);
CREATE INDEX by_event ON observation(
    tenant,connector,incident_id,account,tool,logged_us,record_id
);
"""


def create_snapshot(directory):
    fd, filename = tempfile.mkstemp(suffix=".sqlite", dir=directory)
    os.close(fd)
    now = time.time_ns() // 1000
    scope = ("lab", "audit-main")
    with closing(sqlite3.connect(filename)) as db, db:
        db.execute("PRAGMA foreign_keys=ON")
        db.executescript(SCHEMA)
        db.execute("INSERT INTO feed VALUES(?,?,?,?)", (*scope, uuid4().hex, now))
        db.execute(
            "INSERT INTO incident VALUES(1,?,?,?,?,?,?)",
            (*scope, "case-1", "acct", now - 1_000_000, "high"),
        )
        db.executemany(
            "INSERT INTO observation VALUES(?,?,?,?,?,?,?,?,?)",
            [
                (
                    *scope,
                    "case-1",
                    "acct",
                    "query_account_login",
                    "login-1",
                    now - 3_000_000,
                    "192.0.2.5",
                    "success",
                ),
                (
                    *scope,
                    "case-1",
                    "acct",
                    "query_file_access",
                    "file-1",
                    now - 2_000_000,
                    "report.csv",
                    "download",
                ),
            ],
        )
    return Path(filename)


if __name__ == "__main__":
    print(create_snapshot(Path.cwd()))
