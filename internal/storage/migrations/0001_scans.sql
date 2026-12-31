CREATE TABLE scans (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    kind           TEXT    NOT NULL,
    domain         TEXT    NOT NULL,
    status         TEXT    NOT NULL,
    started_at     INTEGER NOT NULL, -- Unix milliseconds
    finished_at    INTEGER NOT NULL,
    schema_version TEXT    NOT NULL,
    records        INTEGER NOT NULL,
    assets         INTEGER NOT NULL,
    findings       TEXT    NOT NULL, -- JSON: severity -> count
    result         TEXT    NOT NULL  -- JSON: models.ScanJob
);
CREATE INDEX scans_domain ON scans (domain, id);

CREATE TABLE assets (
    host       TEXT PRIMARY KEY,
    domain     TEXT    NOT NULL,
    ips        TEXT    NOT NULL, -- JSON array
    first_seen INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL,
    active     INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX assets_domain ON assets (domain);
