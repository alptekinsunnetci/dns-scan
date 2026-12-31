CREATE TABLE monitors (
    domain      TEXT PRIMARY KEY,
    interval_ms INTEGER NOT NULL,
    discovery   INTEGER NOT NULL,
    webhook     TEXT    NOT NULL,
    enabled     INTEGER NOT NULL,
    created_at  INTEGER NOT NULL,
    last_run    INTEGER,
    next_run    INTEGER NOT NULL,
    last_error  TEXT    NOT NULL DEFAULT ''
);

CREATE TABLE changes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    domain      TEXT    NOT NULL,
    scan_id     TEXT    NOT NULL,
    action      TEXT    NOT NULL,
    type        TEXT    NOT NULL,
    name        TEXT    NOT NULL,
    value       TEXT    NOT NULL,
    detected_at INTEGER NOT NULL
);
CREATE INDEX changes_domain ON changes (domain, id);
