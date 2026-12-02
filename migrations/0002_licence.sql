-- 0002: licence keys and their activations (ADR-0105 §1–§3, RFC-0006 *The website*).
-- Timestamps are RFC 3339 UTC to the second (`2026-12-02T03:04:05Z`), so they sort as text.
CREATE TABLE licence_key (
  id           INTEGER PRIMARY KEY,
  key          TEXT NOT NULL UNIQUE,   -- canonical STB-XXXXX-XXXXX-XXXXX-XXXXX
  buyer_name   TEXT,
  whatsapp     TEXT,                   -- normalised +628…
  store_name   TEXT NOT NULL,
  edition      TEXT NOT NULL CHECK (edition IN ('lite', 'standard', 'pro')),
  update_until TEXT NOT NULL,          -- YYYY-MM-DD, the last day whose releases the licence runs
  created_at   TEXT NOT NULL,
  changed_at   TEXT,                   -- last change of edition or update-until
  blocked_at   TEXT,                   -- refund: the key is refused from then on
  note         TEXT
);

-- One row per PC a key was activated on. `act` is the activation number a licence and a notice
-- carry; AUTOINCREMENT so a number is never given twice, even after the newest row is gone.
CREATE TABLE activation (
  act          INTEGER PRIMARY KEY AUTOINCREMENT,
  key_id       INTEGER NOT NULL REFERENCES licence_key (id),
  part_a       TEXT NOT NULL,          -- fingerprint part A, '' when the PC could not read it
  part_b       TEXT NOT NULL,          -- fingerprint part B, '' when the PC could not read it
  activated_at TEXT NOT NULL,
  revoked_at   TEXT,                   -- set when the key moved to another PC
  signed_at    TEXT,                   -- when a licence for this activation was last signed
  how          TEXT NOT NULL CHECK (how IN ('online', 'request_code', 'support')),
  counted      INTEGER NOT NULL CHECK (counted IN (0, 1)),  -- a move counted against the limit
  CHECK (part_a <> '' OR part_b <> '')
);

CREATE INDEX activation_by_key ON activation (key_id, activated_at);
-- At most one active activation per key: a move revokes the old one before recording the new.
CREATE UNIQUE INDEX activation_one_active ON activation (key_id) WHERE revoked_at IS NULL;
