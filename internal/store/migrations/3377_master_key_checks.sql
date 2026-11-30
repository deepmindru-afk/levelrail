-- Fingerprint of the master key the last escrow bundle holds, so a rotation
-- can flag the bundle as stale. Empty for bundles made before this column.
ALTER TABLE control_plane_dr_settings ADD COLUMN escrow_master_fp TEXT NOT NULL DEFAULT '';

-- Set only by the lost master key override: boot then accepts this key even
-- though older stored secrets do not unwrap under it.
CREATE TABLE IF NOT EXISTS master_key_lost_ack (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    master_fp   TEXT NOT NULL,
    unreadable  INTEGER NOT NULL,
    accepted_at TEXT NOT NULL
);
