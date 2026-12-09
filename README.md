# stb-web

The website for **SistemTokoBangunan** (sistemtokobangunan.com): server-rendered pages served by
one Rust binary built on axum and tokio, with SQLite storage, and the licence service: the
licence API in `stb-web` and the licence signer `stb-signer`, a second binary and the only
process that reads the licence private key. See RFC-0001, RFC-0006, ADR-0003, ADR-0004, ADR-0009
and ADR-0105 in the SistemTokoBangunan wiki. Deployment: `deploy/README.md`.

## Build

The licence formats come from the app repository's `crates/licence`, taken by path
(`../app/crates/licence`, ADR-0101 §1), so **the app repository must be checked out beside this
one** as `../app`. `--locked` does not pin a path dependency: a build compiles whatever `../app`
has checked out. For a release build `../app` is on `main` at the merged licence crate
(`3269b43` or later) with nothing changed (`git -C ../app status --porcelain` prints nothing),
and `git -C ../app rev-parse HEAD` goes in the deploy log; a build on the server needs both
repositories side by side there. See `deploy/README.md` step 1.

`cargo run -- …` runs `stb-web` (the default binary); the signer is
`cargo run --bin stb-signer -- …`.

## Run

The licence API signs through a running signer. For a local run, first start one with a
throw-away key, never the production seed, and keep its files **outside the repository**, so a
`git add -A` can never pick up a seed (`.gitignore` also lists `licence-key`, `dev-licence-key`
and `*.log` as a second guard):

```sh
DEVKEYS=$(mktemp -d)        # under $TMPDIR: outside every repo, not backed up or synced
echo "$DEVKEYS"             # the other terminal sets DEVKEYS to this
cargo run --bin stb-signer -- keygen "$DEVKEYS/dev-licence-key"        # prints the public key
cargo run --bin stb-signer -- serve --key "$DEVKEYS/dev-licence-key" \
  --socket "$DEVKEYS/stb-signer.sock" --log "$DEVKEYS/signatures.log"
```

Then, in another terminal:

```sh
STB_DATABASE_PATH=./dev.db \
STB_BASE_URL=http://127.0.0.1:8080 \
STB_WHATSAPP_NUMBER=6281234567890 \
STB_CONTACT_EMAIL=halo@example.com \
STB_SIGNER_SOCKET="$DEVKEYS/stb-signer.sock" \
STB_LICENCE_PUBLIC_KEY=<the public key printed by keygen> \
STB_RELEASES_DIR="$DEVKEYS/releases" \
cargo run -- serve
```

`serve` refuses to start unless `STB_RELEASES_DIR` is an existing folder, so make it first
(`mkdir "$DEVKEYS/releases"`). Delete the folder when done (`rm -r "$DEVKEYS"`). On macOS a
socket path must stay under about 100 bytes; if `$TMPDIR` makes it longer, use
`mktemp -d /tmp/stb.XXXXXX`.

Then open <http://127.0.0.1:8080/healthz>, which answers `ok`.

## Environment variables

| Variable | Required | Meaning |
|---|---|---|
| `STB_DATABASE_PATH` | yes | Path of the SQLite database file. |
| `STB_BASE_URL` | yes | Public base URL of the site, e.g. `https://sistemtokobangunan.com`. A trailing `/` is removed. |
| `STB_WHATSAPP_NUMBER` | yes | The store owner's WhatsApp number used in contact links, e.g. `6281234567890`. |
| `STB_CONTACT_EMAIL` | yes | The site's public contact email, shown as a `mailto:` link next to WhatsApp, e.g. `halo@example.com`. One `@`, a `.` in the domain, no spaces, at most 254 characters. |
| `STB_SIGNER_SOCKET` | yes | The Unix socket `stb-signer` listens on, e.g. `/run/stb-signer/stb-signer.sock`. |
| `STB_LICENCE_PUBLIC_KEY` | yes | The licence public key of `kid` 1 in base32, as `stb-signer keygen` printed it; every signature is checked with it. |
| `STB_RELEASES_DIR` | no | The folder *Rilis* keeps the uploaded installers in, as `release-<id>.exe` (ADR-0125 §4). Default `/var/lib/stb-web/releases`. `serve` refuses to start unless it is an existing directory. The installers are not in the database backup. |
| `STB_BIND` | no | Address and port to listen on. Default `127.0.0.1:8080`. Keep it on loopback: the licence API's rate limit trusts the `X-Forwarded-For` entry Caddy adds. |
| `RUST_LOG` | no | Log filter for `tracing-subscriber`. Default `info`. |

## Owner commands

They need only `STB_DATABASE_PATH`, whose file must already exist (they never create an empty
database; only `serve` does). They print one line (a count and a file name, never lead
data) and exit 0; errors go to stderr with exit 1; wrong arguments print the usage with exit 2.

```sh
STB_DATABASE_PATH=./dev.db cargo run -- waitlist-export waitlist.csv   # UTF-8 CSV for Excel
STB_DATABASE_PATH=./dev.db cargo run -- backup backup-2026-11-09.db     # refuses an existing file
STB_DATABASE_PATH=./dev.db cargo run -- lead-expire                     # prints "deleted N leads"
```

`lead-expire` (ADR-0126 §5) deletes the leads not in status `beli` whose last sign-up is 12
calendar months old or more, with their download tokens, and writes one `admin_log` row with the
count only, in one transaction. The server runs it daily from cron
(`deploy/stb-web-backup.cron`).

The CSV holds every waitlist sign-up, oldest first. Values starting with `=`, `+`, `-`, `@`, a tab or a
carriage return (including WhatsApp numbers, `'+628…`) get a leading `'` so a spreadsheet does not run them as
formulas. The backup is a consistent copy made with SQLite's online backup API, safe while the
server runs.

## Licence commands

The licence server commands (ADR-0105 §6) need `STB_DATABASE_PATH` (an existing database);
`licence-sign-request` also needs `STB_SIGNER_SOCKET` and `STB_LICENCE_PUBLIC_KEY` and a running
signer; `licence-open` needs only `STB_LICENCE_PUBLIC_KEY`. Wrong arguments print the usage
with exit 2; a refusal prints `error: …` on stderr with exit 1.

```sh
stb-web licence-create --edition <lite|standard|pro> --store <name> [--buyer <name>] [--whatsapp <no>] [--update-until YYYY-MM-DD]
stb-web licence-show <key>
stb-web licence-change <key> [--edition <lite|standard|pro>] [--update-until YYYY-MM-DD]
stb-web licence-block <key>
stb-web licence-unblock <key>
stb-web licence-sign-request <code> <out.lic> [--force]
stb-web licence-open <file>
```

- `licence-create` makes a random key and prints only the key on stdout; update-until defaults
  to 12 months after today (Jakarta). The store name must be one the licence can carry (1 to
  100 characters, no control characters); the WhatsApp number is stored as `+628…`.
- `licence-show` prints the key, its activations and its counted moves in the last 365 days
  (never the WhatsApp number).
- `licence-change` changes the edition and/or update-until and sets `changed_at`, so the store's
  next daily check brings a new licence; `licence-block` blocks the key (a refund);
  `licence-unblock` clears the block and sets `changed_at`, so the blocked PC's next daily check
  brings a new licence (ADR-0108); a key not blocked is left as it is.
- `licence-sign-request` records the activation of a request code (`request_code`; with
  `--force`, a move beyond the limit is recorded as `support`), signs the licence through the
  signer and writes it to `<out.lic>`, which must not exist yet.
- `licence-open` needs only `STB_LICENCE_PUBLIC_KEY`: it opens a licence or notice text from a
  file with the crate's `open`, as the app does, and prints its fields or why it does not open.
- A `--update-until` before today (Jakarta) prints a warning on stderr; the command proceeds.

## Back-office accounts

The back office (`/admin`, ADR-0124) has no sign-up page: its accounts are made on the server.
The commands need `STB_DATABASE_PATH` (an existing database) and ask their questions on the
terminal: passwords without echo, at least 12 characters, typed twice.

```sh
stb-web admin-create <username>          # password, then the TOTP key to add to the
                                         # authenticator app, then one code from the app
stb-web admin-reset-password <username>  # a new password; ends the account's sessions
stb-web admin-reset-totp <username>      # a lost phone: a new TOTP key and one code from it;
                                         # ends the account's sessions
```

- The username is 3 to 32 characters of `a-z`, `0-9`, `.`, `_` and `-`.
- `admin-create` prints the TOTP key as Base32 and as an `otpauth://` link, and saves the
  account only after a right code; run it with the owner present, who adds the key to their
  phone. `admin-reset-totp` likewise changes nothing on a wrong code.
- Each writes one `admin_log` row (`akun_buat`, `akun_reset_sandi`, `akun_reset_totp`).
- When stdin is not a terminal, answers are read as plain lines, so a script can drive them.
- If typing stays invisible after Ctrl+C at a password prompt, run `stty echo`.

## The signer

```sh
stb-signer keygen <seed-file>        # on the owner's laptop, into a mktemp -d folder outside
                                     # every repo: writes the seed (0600), prints the public key
stb-signer serve --key <file> --socket <path> --log <file> [--kid <n>]
```

## Checks

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```
