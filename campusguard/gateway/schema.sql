CREATE TABLE IF NOT EXISTS clock (
    id INTEGER PRIMARY KEY CHECK(id=1),
    tick INTEGER NOT NULL
) STRICT;
INSERT OR IGNORE INTO clock VALUES (1, 0);

CREATE TABLE IF NOT EXISTS appliance (
    id INTEGER PRIMARY KEY CHECK(id=1),
    code TEXT NOT NULL,
    key_id TEXT NOT NULL,
    stream_head INTEGER NOT NULL DEFAULT 0,
    acknowledged INTEGER NOT NULL DEFAULT 0,
    generation INTEGER NOT NULL DEFAULT 0,
    hold INTEGER NOT NULL DEFAULT 0 CHECK(hold IN (0,1))
) STRICT;

CREATE TABLE IF NOT EXISTS installed (
    generation INTEGER PRIMARY KEY,
    expected_parent INTEGER NOT NULL,
    body TEXT NOT NULL,
    digest TEXT NOT NULL,
    applied_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS refusal (
    generation INTEGER PRIMARY KEY,
    digest TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS outbox (
    sequence INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    tick INTEGER NOT NULL,
    envelope TEXT NOT NULL,
    fingerprint TEXT NOT NULL UNIQUE
) STRICT;

-- 本网关已接受的控制权交接围栏；存在记录后，旧谱系策略一律不得应用。
CREATE TABLE IF NOT EXISTS takeover (
    gateway TEXT PRIMARY KEY,
    epoch INTEGER NOT NULL CHECK(epoch>=2),
    certificate TEXT NOT NULL,
    fingerprint TEXT NOT NULL UNIQUE,
    decision_id TEXT NOT NULL,
    decision_digest TEXT NOT NULL,
    accepted_at INTEGER NOT NULL
) STRICT;
