-- 0003: the back office (RFC-0008 §7; ADR-0124, ADR-0125, ADR-0126): admin accounts, sessions and
-- the append-only admin log, releases and one-time download tokens, the follow-up message
-- templates, and the lead columns *Prospek* needs. Website plan 2, Task 1.
-- Timestamps are RFC 3339 UTC to the second (`2026-12-09T03:04:05Z`), as in 0001–0002.

CREATE TABLE admin_user (
  id             INTEGER PRIMARY KEY,
  username       TEXT NOT NULL UNIQUE,
  password_phc   TEXT NOT NULL,          -- Argon2id PHC string
  totp_secret    BLOB NOT NULL,          -- raw bytes, shown once as Base32
  last_totp_step INTEGER,                -- a code from this step or an earlier one is refused
  role           TEXT NOT NULL DEFAULT 'owner' CHECK (role IN ('owner')),
  created_at     TEXT NOT NULL,
  disabled_at    TEXT
);

CREATE TABLE admin_session (
  id           INTEGER PRIMARY KEY,
  token_sha256 TEXT NOT NULL UNIQUE,     -- the cookie's token is never stored
  user_id      INTEGER NOT NULL REFERENCES admin_user (id) ON DELETE CASCADE,
  csrf         TEXT NOT NULL,
  created_at   TEXT NOT NULL,
  expires_at   TEXT NOT NULL
);

CREATE TABLE admin_log (
  id          INTEGER PRIMARY KEY,
  at          TEXT NOT NULL,
  user_id     INTEGER REFERENCES admin_user (id),  -- NULL for a failed sign-in or a server command
  action      TEXT NOT NULL,
  subject     TEXT NOT NULL,
  before_json TEXT,
  after_json  TEXT
);
CREATE TRIGGER admin_log_no_update BEFORE UPDATE ON admin_log
BEGIN SELECT RAISE(ABORT, 'admin_log is append-only'); END;
CREATE TRIGGER admin_log_no_delete BEFORE DELETE ON admin_log
BEGIN SELECT RAISE(ABORT, 'admin_log is append-only'); END;

CREATE TABLE release (
  id                INTEGER PRIMARY KEY,
  version           TEXT NOT NULL UNIQUE,
  notes             TEXT NOT NULL DEFAULT '',
  size_bytes        INTEGER NOT NULL,
  sha256            TEXT NOT NULL,
  state             TEXT NOT NULL DEFAULT 'draf' CHECK (state IN ('draf', 'pilot', 'publik')),
  pilot_code_sha256 TEXT UNIQUE,         -- set exactly while the release is the pilot
  uploaded_at       TEXT NOT NULL,
  state_changed_at  TEXT NOT NULL,
  downloads         INTEGER NOT NULL DEFAULT 0,
  CHECK ((state = 'pilot') = (pilot_code_sha256 IS NOT NULL))
);
-- At most one pilot and one public release.
CREATE UNIQUE INDEX release_one_pilot ON release (state) WHERE state = 'pilot';
CREATE UNIQUE INDEX release_one_publik ON release (state) WHERE state = 'publik';

CREATE TABLE download_token (
  id           INTEGER PRIMARY KEY,
  token_sha256 TEXT NOT NULL UNIQUE,
  lead_id      INTEGER NOT NULL REFERENCES lead (id) ON DELETE CASCADE,
  release_id   INTEGER NOT NULL REFERENCES release (id) ON DELETE CASCADE,
  created_at   TEXT NOT NULL,
  used_at      TEXT
);

CREATE TABLE message_template (
  stage      TEXT PRIMARY KEY
             CHECK (stage IN ('hari_1', 'hari_3', 'hari_7', 'hari_12', 'hari_14', 'setelah', 'waitlist')),
  text       TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
INSERT INTO message_template (stage, text, updated_at) VALUES
  ('hari_1', 'Halo {nama}, terima kasih sudah mencoba SistemTokoBangunan untuk {toko}. Kalau ada kendala saat memasang aplikasinya, balas pesan ini saja ya.', '2026-12-09T00:00:00Z'),
  ('hari_3', 'Halo {nama}, bagaimana SistemTokoBangunan di {toko} sejauh ini? Sudah sempat mencatat kasbon pelanggan? Kalau perlu dibantu, kami siap.', '2026-12-09T00:00:00Z'),
  ('hari_7', 'Halo {nama}, masa coba SistemTokoBangunan di {toko} tinggal {sisa_hari} hari. Ada yang ingin ditanyakan atau mau kami bantu atur?', '2026-12-09T00:00:00Z'),
  ('hari_12', 'Halo {nama}, masa coba SistemTokoBangunan di {toko} tinggal {sisa_hari} hari. Kalau ingin lanjut memakai, kami bantu pilih paket yang cocok.', '2026-12-09T00:00:00Z'),
  ('hari_14', 'Halo {nama}, hari ini hari terakhir masa coba SistemTokoBangunan di {toko}. Mau kami bantu pilih paket yang cocok?', '2026-12-09T00:00:00Z'),
  ('setelah', 'Halo {nama}, masa coba SistemTokoBangunan di {toko} sudah selesai. Kalau ingin melanjutkan, balas pesan ini dan kami bantu.', '2026-12-09T00:00:00Z'),
  ('waitlist', 'Halo {nama}, terima kasih sudah mendaftar untuk dikabari tentang SistemTokoBangunan. Aplikasinya sekarang sudah bisa dicoba gratis 14 hari.', '2026-12-09T00:00:00Z');

ALTER TABLE lead ADD COLUMN notes TEXT NOT NULL DEFAULT '';
ALTER TABLE lead ADD COLUMN last_signup_at TEXT;
ALTER TABLE lead ADD COLUMN last_download_at TEXT;
ALTER TABLE lead ADD COLUMN updated_at TEXT;
UPDATE lead SET last_signup_at = created_at;
