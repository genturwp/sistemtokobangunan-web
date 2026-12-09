# Deploying stb-web

How to run sistemtokobangunan.com on one server: the `stb-web` binary under systemd, Caddy in
front for HTTPS, a daily database backup by cron (RFC-0001, ADR-0003 in the wiki), the
licence signer `stb-signer`, the only process that reads the licence private key (ADR-0004,
ADR-0105), and the back office at `/admin` with its installers folder (RFC-0008, ADR-0124 to
ADR-0127).

| File | Installed as |
|---|---|
| `stb-web.service` | `/etc/systemd/system/stb-web.service` |
| `stb-signer.service` | `/etc/systemd/system/stb-signer.service` |
| `env.example` | `/etc/stb-web/env` (owner `stb`, mode 0600, real values filled in) |
| `Caddyfile` | `/etc/caddy/Caddyfile` |
| `stb-web-backup.cron` | `/etc/cron.d/stb-web-backup` (owner root, mode 0644, no `.cron` suffix) |
| (the seed from `stb-signer keygen`) | `/etc/stb-signer/licence-key` (owner `stb-signer`, mode 0400, directory 0700) |

These files target **any x86-64 Linux VPS with systemd and Caddy**. They have not yet been run
on a Linux server: the unit, Caddyfile and cron syntax are unverified until the first
deployment.

## Before going live (gate)

Do not deploy publicly until the owner has:

1. **chosen the VPS** provider and region (wiki OQ-128);
2. **confirmed the domain** `sistemtokobangunan.com`: registered, and who holds it (RFC-0001
   open question 10);
3. **approved the policy texts** at `/privasi` and `/syarat` (`templates/privacy.html`,
   `templates/terms.html`; ADR-0127 §5). They are not legal advice.

## Server prerequisites

- x86-64 Linux with systemd, cron, the `tzdata` package (for `Asia/Jakarta`) and the `sqlite3`
  command-line tool (package `sqlite3`), which restoring a backup needs (see *Restoring from a
  backup*).
- [Caddy](https://caddyserver.com/docs/install) installed as a systemd service from its
  official packages.
- DNS `A` (and `AAAA` if the server has IPv6) records for `sistemtokobangunan.com` and
  `www.sistemtokobangunan.com` pointing at the server.
- Ports 80 and 443 open to the internet (Caddy needs both for certificates). Port 8080 stays
  closed: `stb-web` listens on `127.0.0.1` only.

## 1. Build the binaries for Linux x86-64

The release binaries must be **Linux x86-64** builds. We develop on macOS, and a macOS build
does not run on the server. One build gives both `stb-web` and `stb-signer`.

**The build needs the app repository beside this one.** The licence formats come from the
app's `crates/licence`, taken by path (`stb-licence = { path = "../app/crates/licence" }` in
`Cargo.toml`, ADR-0101 §1), and that crate inherits its settings from the app's workspace. So
`../app` must be a checkout of the app repository, and `--locked` does not pin it: the build
compiles whatever `../app` has checked out, including the signer's payload checks and the
payload format. Before every release build, check that `../app` is on `main` at the merged
licence crate (`3269b43` or later), with nothing changed:

```sh
git -C ../app fetch origin
git -C ../app switch main && git -C ../app pull --ff-only
git -C ../app status --porcelain                 # expect: nothing
git -C ../app merge-base --is-ancestor 3269b43 HEAD && echo ok   # expect: ok
git -C ../app rev-parse HEAD                     # write this commit in the deploy log
```

If `status --porcelain` prints anything, or `../app` is on a feature branch, stop: the build
would ship unmerged licence code.

Then either:

- **cross-compile** from macOS with [cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild)
  (needs `zig` and `rustup target add x86_64-unknown-linux-gnu`). This built the release
  deployed on 2026-11-11 (the server is Ubuntu 24.04); the release with `stb-signer` has not
  been built this way yet:

  ```sh
  cargo zigbuild --release --locked --target x86_64-unknown-linux-gnu
  # gives target/x86_64-unknown-linux-gnu/release/stb-web and .../stb-signer
  ```

- or **build on the server** (or any x86-64 Linux machine): install Rust with
  [rustup](https://rustup.rs) and a C compiler (SQLite is compiled in; on Debian/Ubuntu
  `apt install build-essential`), copy **both repositories side by side** there (the web
  repository as `web/` and the app repository, checked as above, as `app/` in the same
  folder), then, in `web/`:

  ```sh
  cargo build --release --locked  # gives target/release/stb-web and target/release/stb-signer
  ```

The steps below write `target/release/…`; with zigbuild the files are under
`target/x86_64-unknown-linux-gnu/release/`.

## 2. User and directories (once)

```sh
sudo useradd --system --home-dir /var/lib/stb-web --shell /usr/sbin/nologin stb
sudo install -d -o stb -g stb -m 0750 /var/lib/stb-web /var/backups/stb-web
sudo install -d -o root -g root -m 0755 /opt/stb-web /opt/stb-web/static /etc/stb-web
# The licence signer (ADR-0105 §4): its own user, which no person logs in as, and the key's
# directory, which only it can enter.
sudo useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin stb-signer
sudo install -d -o stb-signer -g root -m 0700 /etc/stb-signer
# The installers the back office's Rilis uploads (STB_RELEASES_DIR, ADR-0125 §4).
sudo install -d -o stb -g stb -m 0750 /var/lib/stb-web/releases
```

`stb-signer` runs with group `stb` (its unit says `Group=stb`), so the socket it creates is
group `stb` and only `stb-web` (user `stb`) can connect. It needs no membership in `stb` for
that; systemd sets the group. The unit makes `/run/stb-signer` (0750) and `/var/lib/stb-signer`
(0700) itself.

`/var/lib/stb-web` must exist before the service starts: the unit lists it in
`ReadWritePaths=`, which also covers `/var/lib/stb-web/releases`. `stb-web serve` refuses to
start unless the releases folder exists (it logs "STB_RELEASES_DIR is not an existing
directory"), so it is made here, before the first start.

The service itself cannot write `/var/backups/stb-web` (only the cron job, outside the sandbox,
writes there), so a compromised web process cannot delete the backups.

## 3. Binary and static files

From the repository root, after the build:

```sh
sudo install -o root -g root -m 0755 target/release/stb-web /opt/stb-web/stb-web
sudo install -o root -g root -m 0755 target/release/stb-signer /opt/stb-web/stb-signer
sudo cp -R static/. /opt/stb-web/static/
sudo chown -R root:root /opt/stb-web/static
```

The templates are compiled into the binary; only `static/` is copied. `stb-web serve` finds it
through the unit's `WorkingDirectory=/opt/stb-web`.

## 4. Environment

```sh
sudo install -o stb -g stb -m 0600 deploy/env.example /etc/stb-web/env
sudo -e /etc/stb-web/env
```

Fill in real values. `STB_WHATSAPP_NUMBER` is **digits only, country code first, no `+`**
(e.g. `6281234567890`), because it is used in `https://wa.me/<number>` links. The server
checks it at start-up: it must be `62` followed by 8 to 13 digits, otherwise `stb-web serve`
logs "environment variable STB_WHATSAPP_NUMBER has an invalid value" (see `journalctl -u
stb-web`) and exits, so the placeholder from `env.example` is refused too.
`STB_CONTACT_EMAIL` is the public contact address shown as a `mailto:` link on the home and
privacy pages; it is checked the same way (one `@` with text on both sides, a `.` after the
`@`, no spaces, at most 254 characters), so its placeholder is refused as well. `STB_BASE_URL` has
no trailing slash. Keep `KEY=value` lines with no quotes or spaces: systemd and the cron job's
`/bin/sh` both read this file.

`STB_BIND` stays on `127.0.0.1`. The licence API's rate limit reads the client's address from
the last `X-Forwarded-For` entry, which Caddy adds; a client reaching `stb-web` directly could
write that header itself.

`STB_SIGNER_SOCKET` is `/run/stb-signer/stb-signer.sock` (the path in `stb-signer.service`).
`STB_LICENCE_PUBLIC_KEY` is the **public** key `stb-signer keygen` printed (step 5a); never the
seed. `stb-web` checks every signature the signer returns with it, and refuses to start when
either is missing or the key is not 32 bytes of base32 (the placeholder is refused).

`STB_RELEASES_DIR` is `/var/lib/stb-web/releases`, the folder made in step 2. It may be left
out (that path is the default); `env.example` writes it so the file says where installers are.

The file is owned by `stb` because the backup cron job and the licence commands run as `stb`
and read it. It holds no password today; keep it 0600 anyway, since later plans add secrets
here.

## 5a. The licence key (once, the owner)

The key pair is made on the **owner's laptop**, never on the server, so the offline copy never
has to leave the server (ADR-0105 §5):

**Never write the seed inside a repository** (a `git add -A` would commit the private key, and
a push would publish it: a new key pair and a new app release, ADR-0004), nor in a folder that
Time Machine backs up or that iCloud, Dropbox or the like syncs: `rm` removes the file, not the
copies already in a backup or the cloud. A fresh `mktemp -d` folder is under `$TMPDIR`
(`/var/folders/…`), which is outside every repo, not backed up by Time Machine and not synced.
From the repository root (only the build happens there; the seed goes to the temporary folder):

```sh
KEYDIR=$(mktemp -d)
cargo run --release --bin stb-signer -- keygen "$KEYDIR/licence-key"
```

It writes the seed to `$KEYDIR/licence-key` (mode 0600, never over an existing file) and
prints the **public key** on one line. The public key is not secret: it goes into
`STB_LICENCE_PUBLIC_KEY` (step 4) and into the app as `kid` 1. The seed is the secret:

1. Store the seed's text in the password manager (the encrypted offline copy of ADR-0004), for
   example `pbcopy < "$KEYDIR/licence-key"`, paste it, then copy something else so the
   clipboard no longer holds it.
2. Copy it to the server, from the same terminal, through the multiplexed SSH connection
   (`HOST` as in `.claude/local.md`). This needs **sudo without a password** on the server (the
   deploy user has it): with a password prompt, sudo has no terminal to ask on, fails, and
   nothing is written. The seed travels on SSH's standard input, so it is never in a command
   line, the shell history or sudo's log.

   ```sh
   ssh HOST 'sudo sh -c "umask 077 && cat > /etc/stb-signer/licence-key && chown stb-signer:root /etc/stb-signer/licence-key && chmod 0400 /etc/stb-signer/licence-key"' < "$KEYDIR/licence-key"
   ssh HOST 'sudo ls -l /etc/stb-signer'    # expect: -r-------- 1 stb-signer root ... licence-key
   ```

3. Delete the laptop copy: `rm -r "$KEYDIR"`.

The signer refuses a seed file whose mode is not 0400 or 0600. Backups of the database never
hold the key. A VPS snapshot of the whole disk does: if snapshots are switched on, they hold
the key too.

## 5b. The signer

```sh
sudo install -o root -g root -m 0644 deploy/stb-signer.service /etc/systemd/system/stb-signer.service
sudo systemd-analyze verify /etc/systemd/system/stb-signer.service
sudo systemctl daemon-reload
sudo systemctl enable --now stb-signer
systemctl status stb-signer
sudo journalctl -u stb-signer -n 5
```

At start the signer logs one line, `stb-signer: kid 1 public key <KEY>; listening on
/run/stb-signer/stb-signer.sock`. **Compare `<KEY>` with `STB_LICENCE_PUBLIC_KEY`:**

```sh
sudo journalctl -u stb-signer -n 20 | grep 'public key'
sudo grep STB_LICENCE_PUBLIC_KEY /etc/stb-web/env
```

They must be the same text (and the same as the key built into the app as `kid` 1). If they
differ, the wrong seed is installed: `stb-web` would refuse every signature (answering `busy`).

Check that only `stb` can reach the socket, and that `stb-web`'s sandbox lets it connect (this
could not be tested on macOS; `ProtectSystem=strict` makes `/run` read-only, which should not
stop a connection to a socket):

```sh
ls -l /run/stb-signer/          # expect: srw-rw---- stb-signer stb ... stb-signer.sock
sudo systemd-run --wait --pipe -p User=stb -p Group=stb -p ProtectSystem=strict \
  -p ProtectHome=true -p PrivateTmp=true -p NoNewPrivileges=true \
  python3 -c 'import socket; s = socket.socket(socket.AF_UNIX); s.connect("/run/stb-signer/stb-signer.sock"); print("connected")'
                                 # expect: connected
sudo -u nobody python3 -c 'import socket; s = socket.socket(socket.AF_UNIX); s.connect("/run/stb-signer/stb-signer.sock")'
                                 # expect: PermissionError
```

A connection that has not sent its whole request line within 5 seconds is closed by the signer
without signing or logging, and it serves at most 32 connections at once (one more is closed at
once), so a stuck or hostile client in group `stb` cannot hold it. If the
sandboxed check fails with `Read-only file system`, add `ReadWritePaths=/run/stb-signer` to
`stb-web.service` (the directory's mode still keeps `stb` from creating or removing files
there). `systemd-analyze security stb-signer` shows how exposed the unit is.

**The signer's log** `/var/lib/stb-signer/signatures.log` gets one line per signature, never
the payload or the seed: UTC time, `licence` or `notice`, the key, the licence's edition
(`lite`, `standard`, `pro`) or the notice's kind (`moved`, `blocked`), the `act`, and the
SHA-256 of the payload:

```text
2026-12-02T03:00:00Z licence STB-0C1G6-0R30C-1G60R-30C1H standard 41 9b92298b…
2026-12-02T03:01:01Z notice STB-0C1G6-0R30C-1G60R-30C1H moved 41 547dfe06…
```

Beyond 120 signatures in an hour the signer refuses, and logs `<time> refused busy <n>` at most
once a minute, `<n>` being the refusals since the last such line (refusals after the last line
of a burst show up in the next one). A line is about 140 bytes and there are at most 120
signatures an hour: a few MB a year at most. It is the record of what was signed, so keep
it. If it ever needs rotating, rotate it yearly and restart the signer (it keeps the file open
and opens a new one at start), for example `/etc/logrotate.d/stb-signer`:

```text
/var/lib/stb-signer/signatures.log {
    yearly
    rotate 50
    missingok
    notifempty
    nocreate
    postrotate
        systemctl restart stb-signer
    endscript
}
```

(`nocreate`: the signer creates the new log with mode 0600 itself; never `copytruncate`, which
can lose a line written during the copy.)

## 5c. The website service

The signer must be running before `stb-web` answers licence requests (`stb-web.service` wants
and starts after `stb-signer.service`), and `/etc/stb-web/env` must hold `STB_SIGNER_SOCKET`
and `STB_LICENCE_PUBLIC_KEY` **before** `stb-web` starts, or it exits at start-up.

```sh
sudo install -o root -g root -m 0644 deploy/stb-web.service /etc/systemd/system/stb-web.service
sudo systemd-analyze verify /etc/systemd/system/stb-web.service
sudo systemctl daemon-reload
sudo systemctl enable --now stb-web
systemctl status stb-web
curl -s http://127.0.0.1:8080/healthz      # expect: ok
journalctl -u stb-web -n 50
```

`serve` creates the database and applies migrations on first start.

## 6. Caddy (HTTPS)

```sh
sudo install -o root -g root -m 0644 deploy/Caddyfile /etc/caddy/Caddyfile
caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
sudo systemctl reload caddy
curl -s https://sistemtokobangunan.com/healthz                  # expect: ok
curl -sI https://www.sistemtokobangunan.com/ | head -n 3        # expect: 301 to the bare domain
curl -sI https://sistemtokobangunan.com/ | grep -iE 'strict-transport|x-frame'
# expect:
#   strict-transport-security: max-age=31536000
#   x-frame-options: DENY
```

The site block compresses responses (`encode zstd gzip`) and sends four headers:

- `Strict-Transport-Security: max-age=31536000` (HSTS, one year). HTTPS is confirmed working on
  the final domain (live since 2026-11-11). There is no `includeSubDomains` (www only redirects)
  and no `preload` (hard to undo).
- `X-Frame-Options: DENY`: `/admin` holds the back-office sign-in form, and no page is meant to
  be framed by another site.
- `X-Content-Type-Options: nosniff`.
- `Referrer-Policy: strict-origin-when-cross-origin`.

**Do not turn on Caddy's access log for this site** (the Caddyfile has no `log` directive, and
should keep none). Secrets travel in addresses: one-time download tokens (`/unduh/<token>` and
`/coba-gratis/terima-kasih?unduh=<token>`) and pilot codes (`/coba-gratis/pilot/<code>`). An
access log would keep them, readable by whoever reads the logs. If logs are ever needed, strip
the path and query of those routes first.

Caddy sets no limit on the size of a request body, so an installer upload reaches `stb-web`
whole, and `stb-web` refuses one over 25 MiB with the form and 'File lebih dari 25 MB.' (step 8
checks this).

## 7. Daily backup

```sh
sudo install -o root -g root -m 0644 deploy/stb-web-backup.cron /etc/cron.d/stb-web-backup
timedatectl                                   # the cron line assumes the clock is UTC
```

The job runs at 02:00 WIB (19:00 UTC) as `stb`, writes
`/var/backups/stb-web/stb-YYYYMMDD.db`, and then deletes backups 14 days old or more. If
`timedatectl` shows a time zone other than UTC, change the schedule as the file's comment says.
Check that it works by running the same command once by hand with a test file name:

```sh
sudo -u stb sh -c 'set -a && . /etc/stb-web/env && set +a && /opt/stb-web/stb-web backup /var/backups/stb-web/manual-test.db'
sudo -u stb sqlite3 /var/backups/stb-web/manual-test.db 'PRAGMA integrity_check; SELECT count(*) FROM lead;'
sudo rm -f /var/backups/stb-web/manual-test.db /var/backups/stb-web/manual-test.db-wal /var/backups/stb-web/manual-test.db-shm
```

A backup is a WAL-mode database, so opening it with `sqlite3` may leave `-wal` and `-shm`
files beside it; delete them with the file. To inspect a nightly backup, copy it elsewhere
first rather than opening it in place.

The next morning, `journalctl -t stb-web-backup` shows the night's run.

The same file runs **`lead-expire`** at 02:30 WIB (19:30 UTC) as `stb` (ADR-0126 §5): it deletes
the leads not in status `beli` whose last sign-up is 12 calendar months old or more, with their
download tokens, and writes **one `admin_log` row per run** (action `lead_expire`, the count only,
even when the count is 0). It prints only `deleted N leads`, under the tag
`stb-web-lead-expire`: `journalctl -t stb-web-lead-expire` shows each night's run. Check it once
by hand:

```sh
sudo -u stb sh -c 'set -a && . /etc/stb-web/env && set +a && /opt/stb-web/stb-web lead-expire'
                                                    # expect: deleted 0 leads (or a count)
```

**Installers are not in the database backup.** The backup holds the `release` rows (version,
size, SHA-256, state); the `.exe` files in `/var/lib/stb-web/releases` are not copied by the
cron job. Keep each installer's signed file elsewhere too (it is the build's output, on the
laptop), so it can be uploaded again after losing the server.

**The privacy page promises that deleted data leaves the backups** within 15 days (`/privasi`:
'Data yang dihapus juga hilang dari cadangan harian kami paling lambat 15 hari kemudian.'). The
cron job keeps it on the server; the owner keeps it elsewhere:

- the off-site copy keeps no file longer than the server does: mirror the folder with deletes
  (for example `rsync -a --delete`), not an archive that only grows;
- delete `pre-update-*.db` (below) and any hand-made backup within 14 days;
- delete the set-aside `stb.db.broken-<time>*` files of a restore (the file, its `-wal` and
  `-shm`) within 14 days, once what they are kept for is done (*Leads and installers after a
  restore*). They sit in `/var/lib/stb-web`, which the cron job never prunes.

The cron job deletes old backups **only after a night's backup succeeds**, so that failing
backups never empty the folder. On a full disk or a backup error, files older than 15 days stay
until someone looks; the weekly check (*Routine checks*) looks for them. It uses the cron job's
`-mtime +13` (14 days old or more), so it reports a file a day before the 15-day promise below
is broken, not after:

```sh
find /var/backups/stb-web -maxdepth 1 -name 'stb-*.db' -mtime +13     # expect: no output
```

If it prints files, fix the backup first (the manual check above must work), then delete the
files it printed (`sudo find /var/backups/stb-web -maxdepth 1 -name 'stb-*.db' -mtime +13 -delete`).

`stb-web` also has SQLite overwrite a deleted row with zeros (`secure_delete`), so the bytes of
a deleted lead are not carried into later backups in free pages. A delete by hand with
`sqlite3` does not do this unless it starts with `PRAGMA secure_delete = ON;` (step 8 does).

**Off-site copy: the owner's step.** The backups sit on the same VPS as the database, so they
do not survive losing the server. The owner copies `/var/backups/stb-web/` off the server
regularly (for example a daily `scp`/`rsync` pull to another machine, or the VPS provider's
snapshot or object storage). The backups hold leads' names, WhatsApp numbers and emails, and
since the licence release also every **licence key** (a key is a bearer secret: whoever holds it
can activate it and move it off the store's PC) with its buyer's name and WhatsApp number: keep
the off-site copy private, as private as the password manager.

Copy **the signer's log** off-site in the same pull. It is in no backup, and when the server
is lost it is the only record of the highest `act` given, which a restore needs (*Licence
state, before starting again*). It holds keys and `act`s, no buyer data; it is readable only by
root:

```sh
ssh HOST 'sudo cat /var/lib/stb-signer/signatures.log' > signatures-$(date +%Y%m%d).log
```

## 8. Live check

1. Open `https://sistemtokobangunan.com/` on a phone and sign up with a test name.
2. On the server, export and look for the row:

   ```sh
   sudo -u stb sh -c 'set -a && . /etc/stb-web/env && set +a && /opt/stb-web/stb-web waitlist-export /var/lib/stb-web/check.csv'
   sudo cat /var/lib/stb-web/check.csv
   sudo rm /var/lib/stb-web/check.csv
   ```

3. Delete the test row: in the back office, *Prospek*, open it and press 'Hapus data' (see
   *Back office* below). Before the back office exists, use `sqlite3` while the service runs
   (SQLite WAL allows it), with the test row's stored WhatsApp number (`+628…`):

   ```sh
   sudo -u stb sqlite3 /var/lib/stb-web/stb.db "PRAGMA secure_delete = ON; DELETE FROM lead WHERE kind = 'waitlist' AND whatsapp = '+628XXXXXXXXXX';"
   ```

4. The back office, once an account exists (*Back office* below). On the laptop, sign in at
   `https://sistemtokobangunan.com/admin`, then on *Rilis*:
   - upload a file **over 25 MB** and check the form answers 'File lebih dari 25 MB.' (not a
     502 from Caddy) and that `/var/lib/stb-web/releases` holds no new file
     (`sudo ls -la /var/lib/stb-web/releases`);
   - upload a test installer (a signed `.exe` under 25 MB), press 'Jadikan Pilot', open the
     pilot address it shows once on a phone, fill in the form, download, and check the file
     arrives as `SistemTokoBangunan-Setup-<version>.exe`;
   - open the same download link again: the page says 'Tautan unduhan ini sudah dipakai atau
     sudah tidak berlaku.';
   - 'Tarik' the release (the pilot address now answers 404), then 'Hapus' it; on *Prospek*,
     'Hapus data' the test lead.

## Licence commands

The owner's licence commands (ADR-0105 §6) run as `stb` with the environment file, like the
backup, while the service runs. The shell function below (bash or zsh, on the server) saves
typing:

```sh
stb() { sudo -u stb sh -c 'set -a && . /etc/stb-web/env && set +a && exec /opt/stb-web/stb-web "$@"' stb-web "$@"; }

stb licence-create --edition standard --store "TB Maju Jaya"
                          # prints only the new key; update-until is 12 months ahead unless
                          # --update-until YYYY-MM-DD is given (a date before today only warns)
stb licence-show STB-XXXXX-XXXXX-XXXXX-XXXXX
stb licence-change STB-XXXXX-XXXXX-XXXXX-XXXXX --edition pro --update-until 2028-12-31
stb licence-block STB-XXXXX-XXXXX-XXXXX-XXXXX         # a refund
stb licence-unblock STB-XXXXX-XXXXX-XXXXX-XXXXX       # a block by mistake, or a refund reversed
stb licence-sign-request XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XX /var/lib/stb-web/tb-maju.lic
stb licence-open /var/lib/stb-web/tb-maju.lic        # checks a licence or notice text, prints it
```

`--buyer <name>` and `--whatsapp <number>` are optional. Whatever is typed on the command line
lands in sudo's log (the journal) and the shell history, so the buyer's name and number given
there are kept in both; the example leaves them off. Keep them elsewhere, or accept that copy.

- `licence-show` prints the key's store, buyer, edition, update-until, block, every activation
  (`act`, how, counted, times, parts) and the counted moves of the last 365 days. Times are UTC.
- `licence-change` sets `changed_at`; the store gets the new licence at its next daily check or
  with *Perbarui lisensi*.
- `licence-unblock` clears the block and sets `changed_at` (ADR-0108), and prints the block
  time it cleared. The store stays read-only until its PC next asks: its next daily check, or
  *Perbarui lisensi*, brings a newly signed licence, which lifts the lock (a licence issued
  after the blocked notice wins, ADR-0104). A store that does not go online stays locked until
  then, or until it imports a licence made with `licence-sign-request` from its request code
  (the same PC counts nothing). A key that is not blocked prints `not blocked; nothing
  changed` and changes nothing. If the store is online and still locked a day later, the
  answer that carried the new licence was lost and later checks answer plain `active`: have
  the store press *Perbarui lisensi*. Running `licence-unblock` again does nothing.
- `licence-open <file>` opens a licence or notice text with `STB_LICENCE_PUBLIC_KEY`, as the app
  does, and prints its fields (store, edition, update-until, `act`, parts; or the notice's kind
  and `act`), or why it does not open.
- `licence-sign-request` reads a store's request code (*Kode permintaan*), records the
  activation (as the online activation would: the same PC counts nothing; a move counts and is
  refused beyond 3 in 365 days), signs the licence through the signer and writes it to the
  file, which must not exist yet. `--force` lets support go beyond the limit (recorded as
  `support`); it never signs for an unknown or blocked key or an unrecognisable PC. It needs
  the signer running. Copy the file to the laptop and send it to the store, then delete it:

  ```sh
  ssh HOST 'sudo cat /var/lib/stb-web/tb-maju.lic' > tb-maju.lic
  ssh HOST 'sudo rm /var/lib/stb-web/tb-maju.lic'
  ```

  If it says the activation is recorded but could not be signed, start the signer and run the
  same command again: it signs the same activation and counts nothing more.

Wrong arguments print the usage with exit 2; a refusal prints `error: …` with exit 1.

## Back office

The back office is `https://sistemtokobangunan.com/admin` (*Prospek*, *Rilis*, *Pesan WhatsApp*;
ADR-0124). It has no sign-up page: accounts are made on the server with the `stb` shell function
of *Licence commands* above. Sign-in asks for the username, the password and a code from the
authenticator app.

```sh
stb admin-create <username>             # with the owner present: see below
stb admin-reset-password <username>     # a forgotten password; ends the account's sessions
stb admin-reset-totp <username>         # a lost phone: a new key; ends the account's sessions
```

- **`admin-create` runs with the owner present.** It asks for the password twice (at least 12
  characters, not shown while typed), then prints the TOTP key as Base32 and as an
  `otpauth://` link. The owner adds it to the authenticator app on their phone (as a
  time-based key) and reads back one code; the account is saved only when that code is right.
  The key is never shown again (the server keeps it in the database): clear the terminal
  afterwards (`clear`), and do not paste it into chat or notes. `admin-reset-totp` works the same way.
- The username (3 to 32 characters of `a-z`, `0-9`, `.`, `_`, `-`) lands in sudo's log and the
  shell history; the password and the code do not, since they are typed at the prompts.
- **Pick a username that is not easy to guess** (not `admin`, `owner`, `pemilik` or the
  store's name): anyone who knows it can keep the account locked (*Sign-in limits* below).
- **If typing becomes invisible** after pressing Ctrl+C at a hidden password prompt, run
  `stty echo` (Ctrl+C stops the command before it can turn echo back on).
- **Sign-in limits** (ADR-0124 §4): 5 failed sign-ins per client address, and 5 per username,
  in a **rolling** 15-minute window: each failure counts for the 15 minutes after it, and the
  lock lifts once fewer than 5 failures are that recent. Anyone who knows the admin username can
  therefore lock it with 5 wrong tries, and keep it locked by trying again whenever a place
  frees. `admin-reset-password` does **not** lift the lock (the counters live in the running
  `stb-web`, not in the database). `sudo systemctl restart stb-web` starts the counters from
  zero.
- **At most two password checks run at once** (each takes about 19 MiB of the server's 1 GB).
  A sign-in that arrives while both are busy gets the same 'Terlalu banyak percobaan. Coba lagi
  nanti.' and counts as nothing; trying again a moment later works.
- Each account command, each sign-in, each failed sign-in that was checked and each change in
  the back office writes an `admin_log` row. A sign-in refused by the limits above is **not**
  logged (nothing was checked). A failed sign-in logs the username tried only when it is a
  valid username (else `(invalid)`), so a password typed into the wrong box is never kept. The
  log never holds a lead's notes or contact details, a password or a code.

## Routine checks (weekly)

The backup cron job's failures go only to the journal; nobody is notified. Once a week:

```sh
ls -lt /var/backups/stb-web | head                      # newest stb-YYYYMMDD.db is from last night
journalctl -t stb-web-backup --since "-7 days"          # look for errors from the backup runs
journalctl -t stb-web-lead-expire --since "-7 days"     # one "deleted N leads" a night
find /var/backups/stb-web -maxdepth 1 -name 'stb-*.db' -mtime +13   # expect: no output (14 days old or more)
ls -l /var/lib/stb-web | grep broken                    # expect: nothing older than 14 days
```

If last night's file is missing or the journal shows errors, run the manual backup check in
step 7 and fix the cause before the 14-day retention deletes the last good backups. If the
`find` line prints files, the pruning has stopped with the backups: once the backup works
again, delete those files (`sudo find … -mtime +13 -delete`, step 7), because the privacy page
promises deleted data leaves the backups within 15 days. Delete set-aside `stb.db.broken-*`
files older than 14 days (step 7).

## Updating to a new version

```sh
# build the new binaries first (step 1), then:
sudo -u stb sh -c 'set -a && . /etc/stb-web/env && set +a && /opt/stb-web/stb-web backup /var/backups/stb-web/pre-update-$(date +%Y%m%d%H%M).db'
sudo cp /opt/stb-web/stb-web /opt/stb-web/stb-web.old       # for a rollback
sudo install -o root -g root -m 0755 target/release/stb-web /opt/stb-web/stb-web.new
sudo mv /opt/stb-web/stb-web.new /opt/stb-web/stb-web
sudo install -o root -g root -m 0755 target/release/stb-signer /opt/stb-web/stb-signer.new
sudo mv /opt/stb-web/stb-signer.new /opt/stb-web/stb-signer
sudo cp -R static/. /opt/stb-web/static/
# add any new STB_* variables from deploy/env.example to /etc/stb-web/env first; `stb-web serve`
# exits at start-up if a required one is missing
sudo -e /etc/stb-web/env
sudo systemctl restart stb-signer
sudo systemctl restart stb-web
curl -s http://127.0.0.1:8080/healthz         # expect: ok
```

`stb-web.old` is the previous binary, kept for a rollback; remove it once the update is
confirmed. Migrations run when `serve` starts.
`pre-update-*.db` files are not deleted by the cron job (it only matches `stb-*.db`); remove
them by hand once the update is confirmed.

### First deploy of the licence service (this release)

This release adds the signer, two required variables and migration 2 (the `licence_key` and
`activation` tables), so its first update follows this order instead of the block above:

1. On the laptop: make the key, store the seed in the password manager and note the public key
   (step 5a, up to its item 1; keep `$KEYDIR` until item 6 below).
2. Build (step 1) and take the pre-update backup (the first line of the block above).
3. Keep what a rollback needs:

   ```sh
   sudo cp /opt/stb-web/stb-web /opt/stb-web/stb-web.old
   sudo cp /etc/systemd/system/stb-web.service /etc/stb-web/stb-web.service.old
   ```

4. **Add `STB_SIGNER_SOCKET` and `STB_LICENCE_PUBLIC_KEY` to `/etc/stb-web/env`** (step 4),
   before any new binary is in place: the running old binary ignores them, and the new one
   does not start without them, so from here a restart of either one works.
5. Create the `stb-signer` user and `/etc/stb-signer` (step 2); install both binaries and the
   static files (step 3).
6. Copy the seed to the server and delete the laptop copy (step 5a, items 2 and 3); install and
   start the signer and compare its public key (step 5b).
7. Install the new `stb-web.service` (step 5c), `sudo systemctl daemon-reload`, `sudo systemctl
   restart stb-web`, check `/healthz`.
8. Test with a throw-away key. On the server, `stb licence-create --edition standard --store
   "Uji"` prints the key. On the laptop (any two well-formed parts do; `act` comes from the
   first answer):

   ```sh
   KEY=STB-XXXXX-XXXXX-XXXXX-XXXXX                  # the key just printed
   curl -s https://sistemtokobangunan.com/api/lisensi/aktivasi \
     -d "{\"key\":\"$KEY\",\"fp\":[\"AAAAAAAA\",\"BBBBBBBB\"],\"app_version\":\"1.0.0\"}" \
     > /tmp/uji-answer.json
   cat /tmp/uji-answer.json                         # expect: {"result":"licence","licence":"STB1-…"}
   python3 -c 'import json, sys; print(json.load(sys.stdin)["licence"])' < /tmp/uji-answer.json > /tmp/uji.lic
   STB_LICENCE_PUBLIC_KEY=<the public key> cargo run --quiet -- licence-open /tmp/uji.lic   # in the repo root
                                                    # expect: kind licence, store Uji, edition standard,
                                                    # parts AAAAAAAA BBBBBBBB, and its act
   ```

   (`jq -r .licence` does the same as the `python3` line.) Then block the test key on the server
   (`stb licence-block STB-…`) and check that its PC is told:

   ```sh
   ACT=1                                            # the act licence-open printed
   curl -s https://sistemtokobangunan.com/api/lisensi/status \
     -d "{\"key\":\"$KEY\",\"act\":$ACT,\"fp\":[\"AAAAAAAA\",\"BBBBBBBB\"],\"app_version\":\"1.0.0\"}" \
     > /tmp/uji-status.json
   cat /tmp/uji-status.json                         # expect: {"result":"blocked","notice":"STB1-…"}
   python3 -c 'import json, sys; print(json.load(sys.stdin)["notice"])' < /tmp/uji-status.json > /tmp/uji-notice.txt
   STB_LICENCE_PUBLIC_KEY=<the public key> cargo run --quiet -- licence-open /tmp/uji-notice.txt
                                                    # expect: kind notice blocked, the same act
   rm /tmp/uji-answer.json /tmp/uji.lic /tmp/uji-status.json /tmp/uji-notice.txt
   ```

   The same `licence-open` works on the server: `stb licence-open <file>`.

### First deploy of the back office (this release)

This release adds migration 3 (the back office's tables and the new `lead` columns), the
installers folder that `serve` needs before it starts, the `/syarat` page, the new `/privasi`
and a new cron line. Its first update follows this order:

1. **The owner approves the texts** of `/privasi` and `/syarat` (*Before going live*, item 3).
   The new `/privasi` must be live before any release is made *Pilot* or *Publik*: the trial
   form's consent links to it, and the old text does not mention the trial.
2. Build (step 1) and take the pre-update backup (the first line of *Updating to a new
   version*); keep the old binary (`sudo cp /opt/stb-web/stb-web /opt/stb-web/stb-web.old`).
3. **Make the installers folder before the restart**, or the new `stb-web` does not start:

   ```sh
   sudo install -d -o stb -g stb -m 0750 /var/lib/stb-web/releases
   ```

4. Add `STB_RELEASES_DIR=/var/lib/stb-web/releases` to `/etc/stb-web/env` (step 4).
5. **Compact the database once**, with `stb-web` stopped, after the pre-update backup of step 2
   and before the new binary starts. Leads deleted before this release left their bytes in the
   file's free pages (`secure_delete` was off), and every later backup would copy them; `VACUUM`
   rewrites the file without them:

   ```sh
   sudo systemctl stop stb-web
   sudo -u stb sqlite3 /var/lib/stb-web/stb.db 'VACUUM;'
   ```

   The pre-update backup still holds those bytes: delete it within 14 days (*Updating to a new
   version*).
6. Install both binaries and the static files (the block of *Updating to a new version*:
   `static/site.css` changed), install the new cron file (step 7), then
   `sudo systemctl restart stb-signer stb-web` and check `/healthz`.
7. Check the pages: `https://sistemtokobangunan.com/syarat` and `/privasi` show the approved
   texts and the footer links; the home page still shows the waitlist form (no release is
   *Publik* yet).
8. **`stb admin-create <username>` with the owner present** (*Back office* above), then sign in
   at `https://sistemtokobangunan.com/admin` from the owner's laptop.
9. The live check of step 8, item 4: the upload over 25 MB first, then the pilot round trip.
10. Run `lead-expire` once by hand (step 7) and check `journalctl -t stb-web-lead-expire` the
    next morning.

### Rolling back the back-office release

The older `stb-web` refuses a database at schema version 3, so the old binary goes back
together with the database copy taken before the update (step 2). Sign-ups, back-office
changes and licence changes made since the update are lost, so roll back soon after the update.
Not tried yet:

1. **Stop `stb-web` and restore the pre-update copy**: run the block of *Restoring from a
   backup* with `BACKUP=/var/backups/stb-web/pre-update-YYYYMMDDHHMM.db` (the file of step 2).
   It stops the service and keeps the schema-3 file aside as `stb.db.broken-<time>`.
2. If keys were created, activated, moved or blocked since the update, follow *Licence state,
   before starting again* (`sqlite3` on the file, `stb-web` still stopped) before starting.
3. **Put the previous binary back**, and stop the nightly `lead-expire` line, which the old
   binary does not know:

   ```sh
   sudo mv /opt/stb-web/stb-web.old /opt/stb-web/stb-web
   sudo sed -i '/^[0-9].*stb-web lead-expire/s/^/# /' /etc/cron.d/stb-web-backup
   grep -n 'stb-web lead-expire' /etc/cron.d/stb-web-backup   # expect: the line starts with "# "
   ```

4. **Start and check**:

   ```sh
   sudo systemctl start stb-web
   curl -s http://127.0.0.1:8080/healthz         # expect: ok
   ```

   The home page shows the waitlist form again. `STB_RELEASES_DIR`, the installers folder and
   the new static files do no harm to the old binary; leave them. Leads deleted with 'Hapus
   data' since the update come back and the old binary has no back office: delete them again
   with `sqlite3` as *Leads and installers after a restore* says (with `PRAGMA secure_delete =
   ON;`), then delete the set-aside file within 14 days.

To go forward again, follow *First deploy of the back office* from step 2: migration 3 runs on
the restored file (it is at schema 2), and the `VACUUM` of step 5 is needed again, since the
restored file is the one from before it. Put the `lead-expire` cron line back
(`sudo sed -i '/^# [0-9].*stb-web lead-expire/s/^# //' /etc/cron.d/stb-web-backup`), or install
the cron file again (step 7).

### Rolling back the licence release

It uses the two files kept in step 3 of the first deploy. The older `stb-web` refuses a
database whose schema is newer than it knows (version 2), so putting the old binary back alone
does not work; and the new unit would start the signer again (`Wants=`), so the old unit goes
back too. Not tried yet; to keep every sign-up and key:

```sh
sudo systemctl stop stb-web stb-signer
sudo systemctl disable stb-signer
sudo -u stb sqlite3 /var/lib/stb-web/stb.db 'PRAGMA user_version = 1;'   # the licence tables stay, unused
sudo mv /opt/stb-web/stb-web.old /opt/stb-web/stb-web
sudo install -o root -g root -m 0644 /etc/stb-web/stb-web.service.old /etc/systemd/system/stb-web.service
sudo systemctl daemon-reload
sudo systemctl start stb-web
curl -s http://127.0.0.1:8080/healthz         # expect: ok
```

The extra variables in `/etc/stb-web/env` do no harm to the old binary. To go forward again,
set `PRAGMA user_version = 2;` **before** starting the new `stb-web` (otherwise migration 2 runs
again and fails, since its tables exist). Restoring the pre-update backup instead (below) also
works, but loses sign-ups and keys made since. Leave `/etc/stb-signer/licence-key` in place.

## Restoring from a backup

Set `BACKUP` to the file to restore, then run the block as one command. It runs under
`sudo sh -e`, so it stops at the first failing step. It checks the backup exists before
touching anything, stops the service, moves the live `stb.db` and its `-wal` and `-shm` files
aside under a timestamped name (nothing is deleted) and installs the backup. **It leaves
`stb-web` stopped**: the licence steps below come first.

```sh
BACKUP=/var/backups/stb-web/stb-YYYYMMDD.db
sudo sh -e -c '
  backup="$1"
  dir=/var/lib/stb-web
  aside="$dir/stb.db.broken-$(date +%Y%m%d%H%M%S)"
  test -f "$backup"
  systemctl stop stb-web
  if [ -e "$dir/stb.db" ]; then mv "$dir/stb.db" "$aside"; fi
  if [ -e "$dir/stb.db-wal" ]; then mv "$dir/stb.db-wal" "$aside-wal"; fi
  if [ -e "$dir/stb.db-shm" ]; then mv "$dir/stb.db-shm" "$aside-shm"; fi
  install -o stb -g stb -m 0640 "$backup" "$dir/stb.db"
  echo "installed $backup; old files kept as $aside*; stb-web is stopped"
' restore "$BACKUP"
```

If the block stops part-way, the service stays stopped and the old files are wherever the
last successful step left them (still `stb.db*`, or moved to `stb.db.broken-<time>*`); move
them back or finish the steps by hand. The moved files keep SQLite's naming (`<name>`,
`<name>-wal`), so `sqlite3` opens the old database with its WAL. **Keep the set-aside
`stb.db.broken-<time>*` files** until the steps below are done: sign-ups and licence changes
made after the backup exist only there. They hold every lead present at the restore, so they
are deleted within 14 days (end of *Leads and installers after a restore*).

### Licence state, before starting again

A restore takes the licence tables back to the backup, and some of what it loses does harm in
the field:

- **keys created since:** a store that paid gets `unknown_key` when it activates;
- **moves and revocations since:** the old PC is active again and the new PC's `act` is unknown,
  so two PCs run on one licence and the old one is never told it moved;
- **blocks since:** a refunded key works again;
- **unblocks since:** an unblocked key is blocked again, and its PC is locked again at its next
  check;
- **the `act` counter:** SQLite's `sqlite_sequence` goes back with the file, so new activations
  would get `act` numbers already inside licences in the field, and a later moved notice could
  reach a PC that was never the one revoked.

With `stb-web` still stopped (the licence commands work on the file; they need only
`STB_DATABASE_PATH`, and `sudo -u stb sh -c 'set -a && . /etc/stb-web/env && set +a && …'` as in
step 7 gives it):

1. **Raise the `act` counter** above the highest `act` in the set-aside file, so no number is
   given twice. `ASIDE` is the name the block printed:

   ```sh
   ASIDE=/var/lib/stb-web/stb.db.broken-YYYYMMDDHHMMSS
   sudo -u stb sqlite3 /var/lib/stb-web/stb.db "
     ATTACH '$ASIDE' AS aside;
     INSERT INTO sqlite_sequence (name, seq)
       SELECT 'activation', 0
        WHERE NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = 'activation');
     UPDATE sqlite_sequence
        SET seq = max(seq,
                      (SELECT coalesce(max(act), 0) FROM aside.activation),
                      (SELECT coalesce(max(act), 0) FROM main.activation))
      WHERE name = 'activation';
     DETACH aside;
     SELECT seq FROM sqlite_sequence WHERE name = 'activation';"
   ```

   It prints the new counter: at least the highest `act` in either file.

   **If there is no readable set-aside file** (the server was lost), take the highest `act` from
   the newest off-site copy of the signer's log (its fifth field), add a margin for what was
   signed after that copy, and set the counter to it. The first statement adds the counter's
   row when the restored file has none (a backup taken before the first activation); read the
   printed value back, it must be at least `N`:

   ```sh
   awk '$2 == "licence" || $2 == "notice" { print $5 }' signatures-YYYYMMDD.log | sort -n | tail -1
   N=<that act + 1000>
   sudo -u stb sqlite3 /var/lib/stb-web/stb.db "
     INSERT INTO sqlite_sequence (name, seq)
       SELECT 'activation', 0
        WHERE NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = 'activation');
     UPDATE sqlite_sequence SET seq = max(seq, $N) WHERE name = 'activation';
     SELECT seq FROM sqlite_sequence WHERE name = 'activation';"
   ```

   Without a set-aside file, step 2 cannot run: what the signer's log names since the
   backup (keys, moves) is re-entered by hand with the owner.
2. **Bring back keys and moves** from the set-aside file, in one transaction, so every key
   keeps its text and `id` and no store has to activate again. A guard runs first, in its own
   `sqlite3` call: it counts the `id`s that name a different key in the two files, and the copy
   runs only when that count is `0`. Any other answer (a count, or nothing because the guard
   itself failed) prints `stop: …` and copies nothing: compare the two files by hand. The key
   rows the restored file lacks are copied, and the others take the set-aside
   file's edition, update-until, changes and blocks. Then the activations: **first** the rows
   both files have take the set-aside file's revocations, parts and signing times (the index
   `activation_one_active` allows one active row per key, so the old row must be revoked
   before the new one goes in), **then** the missing rows are copied with their own `act`. The
   last query prints the key and activation counts of both files: each pair must be equal.

   ```sh
   CLASH=$(sudo -u stb sqlite3 /var/lib/stb-web/stb.db "
     ATTACH '$ASIDE' AS aside;
     SELECT count(*) FROM main.licence_key AS m JOIN aside.licence_key AS a ON a.id = m.id
      WHERE a.key <> m.key;")
   if [ "$CLASH" != 0 ]; then
     echo "stop: the guard answered '$CLASH', not 0; nothing was copied"
   else
   sudo -u stb sqlite3 /var/lib/stb-web/stb.db "
     ATTACH '$ASIDE' AS aside;
     BEGIN;
     INSERT INTO main.licence_key (id, key, buyer_name, whatsapp, store_name, edition,
                                   update_until, created_at, changed_at, blocked_at, note)
       SELECT id, key, buyer_name, whatsapp, store_name, edition,
              update_until, created_at, changed_at, blocked_at, note
         FROM aside.licence_key WHERE id NOT IN (SELECT id FROM main.licence_key);
     UPDATE main.licence_key AS k
        SET edition = a.edition, update_until = a.update_until, changed_at = a.changed_at,
            blocked_at = a.blocked_at, note = a.note
       FROM aside.licence_key AS a WHERE a.id = k.id;
     UPDATE main.activation AS m
        SET part_a = a.part_a, part_b = a.part_b, revoked_at = a.revoked_at,
            signed_at = a.signed_at
       FROM aside.activation AS a WHERE a.act = m.act;
     INSERT INTO main.activation (act, key_id, part_a, part_b, activated_at, revoked_at,
                                  signed_at, how, counted)
       SELECT act, key_id, part_a, part_b, activated_at, revoked_at, signed_at, how, counted
         FROM aside.activation WHERE act NOT IN (SELECT act FROM main.activation) ORDER BY act;
     COMMIT;
     SELECT (SELECT count(*) FROM main.licence_key), (SELECT count(*) FROM aside.licence_key),
            (SELECT count(*) FROM main.activation), (SELECT count(*) FROM aside.activation);
     DETACH aside;"
   fi
   ```

   (An `if` rather than `exit`: `exit` would close the SSH session.)

   A failing statement inside the transaction leaves the restored file as it was (sqlite3 stops
   at the error and the open transaction is rolled back when it exits); run step 2 again once
   the cause is fixed.

The signer's log lists every key and `act` signed since the backup, a cross-check of what
step 2 brought back. Then start the service:

```sh
sudo systemctl start stb-web
curl -s http://127.0.0.1:8080/healthz         # expect: ok
```

### Leads and installers after a restore

Straight after the service starts again:

- **Leads deleted since the backup come back**: those deleted with 'Hapus data' on request,
  and those `lead-expire` removed (it removes these again the next night). The set-aside file's
  `admin_log` has each requested one as a `prospek_hapus` row whose subject is
  `lead #<id> (dibuat <created_at>)`. Lead ids are reused after a deletion, so a lead in the
  restored file is the deleted one only when **both** its id and its `created_at` match; an id
  above the restored file's highest `lead.id` was created after the backup and is not there
  to delete (the join below skips it). `ASIDE` is the name the restore block printed; in a
  new shell it is unset, so set it again first
  (`ASIDE=/var/lib/stb-web/stb.db.broken-YYYYMMDDHHMMSS`). This lists the leads to delete
  again:

  ```sh
  sudo -u stb sqlite3 /var/lib/stb-web/stb.db "
    ATTACH '$ASIDE' AS aside;
    SELECT l.id, l.created_at
      FROM main.lead AS l
      JOIN aside.admin_log AS g
        ON g.action = 'prospek_hapus'
       AND g.subject = 'lead #' || l.id || ' (dibuat ' || l.created_at || ')'
     ORDER BY l.id;
    DETACH aside;"
  ```

  Delete each again: open `https://sistemtokobangunan.com/admin/prospek/<id>` and press
  'Hapus data' (without the back office, after a rollback:
  `sudo -u stb sqlite3 /var/lib/stb-web/stb.db "PRAGMA secure_delete = ON; DELETE FROM lead WHERE id = <id> AND created_at = '<created_at>';"`).
- **The installers folder is not restored** with the database. Compare the two:

  ```sh
  sudo -u stb sqlite3 /var/lib/stb-web/stb.db 'SELECT id, version, state, sha256 FROM release;'
  sudo sha256sum /var/lib/stb-web/releases/release-*.exe
  ```

  Each row needs its `release-<id>.exe` with the same SHA-256. A row whose file is missing or
  different cannot be downloaded correctly: 'Tarik' it if it is *Pilot* or *Publik*, 'Hapus' it
  and upload the installer again. A file with no row is left over from an upload after the
  backup: delete it.

**Then delete the set-aside files**, within 14 days of the restore, once the licence merge
(*Licence state, before starting again*) and the re-deletions above are confirmed. They hold
every lead present at the restore, and the privacy page promises deleted data is gone within
15 days. Set `ASIDE` again first if this is a new shell; the `test` stops the line when it is
unset:

```sh
test -n "$ASIDE" && sudo rm -f "$ASIDE" "$ASIDE-wal" "$ASIDE-shm"
```

A backup from before the licence release has no licence tables (and no counter); restore one
only to roll back that release (above). Going forward again from it would start the counter at
1, so apply migration 2 without serving first: any owner command applies pending migrations,
for example `licence-show` with any key (it then reports the key unknown). Then run steps 1
and 2 and only then start the new `stb-web`.
