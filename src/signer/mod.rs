//! `stb-signer`: the only process that reads the licence private key (ADR-0004; ADR-0105 §4–§5;
//! RFC-0006 *The website*, *Signing process*).
//!
//! The website never holds the key. It sends a payload over a Unix socket that only the `stb`
//! group may open, one JSON line `{"payload":"<base32>"}`, and gets one line back,
//! `{"signature":"<base32>"}` or `{"error":"<word>"}`. Before signing, the signer checks the
//! payload with the licence crate's [`validate_payload`] (a well-formed format-1 licence or
//! notice, ADR-0105 §4) and that its `kid` is the signer's own (plan 27 ruling Z15). It appends
//! one line per signature to its own log (UTC time, kind, key, SHA-256 of the payload; never the
//! payload or the seed) and refuses more than [`HOURLY_CAP`] signatures in any rolling hour
//! (ruling L14), so a compromised web process can ask for signatures but cannot read the key,
//! and what it can ask for is bounded and recorded.
//!
//! [`SocketSigner`] is the website's client; [`TestSigner`] signs in process for tests and a
//! local development run, never in production (ruling Z19).

pub mod client;

use std::collections::VecDeque;
use std::fs::{File, OpenOptions, Permissions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use stb_licence::{LicenceError, Opened, base32, validate_payload};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

pub use client::SocketSigner;

/// The key id the signer signs for unless `--kid` says otherwise: the app builds in the public
/// key of `kid` 1 (ADR-0101 §8).
pub const DEFAULT_KID: u8 = 1;

/// Signatures allowed in any rolling hour (ruling L14).
pub const HOURLY_CAP: usize = 120;

/// The longest request line read, newline included (ruling Z15). A licence payload is well under
/// 1 KiB, so 16 KiB leaves room for any format-1 payload and refuses anything meant to exhaust
/// memory.
pub const MAX_LINE: usize = 16 * 1024;

/// The socket's mode: the signer's user and the `stb` group may connect, nobody else
/// (ADR-0105 §4).
pub const SOCKET_MODE: u32 = 0o660;

/// The seed file's mode as `keygen` writes it.
const SEED_MODE: u32 = 0o600;

/// The log file's mode: it holds no secret, but only the signer's user needs it.
const LOG_MODE: u32 = 0o600;

/// How long one side waits for the other to write or read its line.
pub const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// The rolling window of [`HOURLY_CAP`].
const WINDOW: Duration = Duration::from_secs(60 * 60);

/// Something that signs licence and notice payloads: the signer behind its socket
/// ([`SocketSigner`]) or, in tests, [`TestSigner`].
pub trait Signer: Send + Sync {
    /// The Ed25519 signature of `payload`'s exact bytes, or why there is none.
    fn sign(&self, payload: &[u8]) -> Result<[u8; 64], SignerError>;
}

/// Why a payload was not signed.
#[derive(Debug, thiserror::Error)]
pub enum SignerError {
    /// The signer refused the payload itself (the reason word it gave): not a well-formed
    /// format-1 licence or notice, another `kid`, or a request it could not read. Sending it
    /// again gives the same answer.
    #[error("the signer refused the payload: {0}")]
    Refused(String),
    /// The signer reached its hourly cap (ruling L14).
    #[error("the signer is at its hourly limit")]
    Busy,
    /// The signer cannot be reached or did not answer properly: no socket, no permission, a
    /// timeout, a broken answer, or it could not write its log.
    #[error("the signer is unavailable: {0}")]
    Unavailable(#[source] io::Error),
}

impl SignerError {
    /// Whether the cause is the signer's state rather than the payload ([`SignerError::Busy`]
    /// or [`SignerError::Unavailable`]): the API answers `busy` (ruling L11).
    pub fn is_unavailable(&self) -> bool {
        matches!(self, SignerError::Busy | SignerError::Unavailable(_))
    }
}

/// Signs in process with a seed it is given, with the same checks as the real signer (kid
/// [`DEFAULT_KID`]) but no log and no cap. For tests and a local development run only: the
/// production website reaches the key through [`SocketSigner`] (ADR-0004; ruling Z19).
pub struct TestSigner {
    /// The test seed. Never a production key.
    pub seed: [u8; 32],
}

impl Signer for TestSigner {
    fn sign(&self, payload: &[u8]) -> Result<[u8; 64], SignerError> {
        check(payload, DEFAULT_KID)
            .map_err(|refusal| SignerError::Refused(refusal.word().into()))?;
        Ok(stb_licence::sign(&self.seed, payload))
    }
}

impl std::fmt::Debug for TestSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TestSigner { .. }")
    }
}

/// A request line.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    /// The payload's bytes in base32.
    pub(crate) payload: String,
}

/// An answer line: exactly one of the two fields.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Answer {
    /// The 64-byte signature in base32.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) signature: Option<String>,
    /// Why nothing was signed: a [`Refusal::word`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) error: Option<String>,
}

/// Why the signer signed nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The line is not a request: too long, not the JSON, or not base32.
    BadRequest,
    /// The payload is not a well-formed format-1 licence or notice.
    Damaged,
    /// The payload is of a later format; this signer signs format 1 only.
    NewerFormat,
    /// The payload names another key id.
    WrongKid,
    /// The hourly cap is reached.
    Busy,
    /// The log line could not be written, so nothing is signed.
    LogFailed,
}

impl Refusal {
    /// The word in the answer's `error` field.
    pub(crate) fn word(self) -> &'static str {
        match self {
            Refusal::BadRequest => "bad_request",
            Refusal::Damaged => "damaged",
            Refusal::NewerFormat => "newer_format",
            Refusal::WrongKid => "wrong_kid",
            Refusal::Busy => BUSY,
            Refusal::LogFailed => LOG_FAILED,
        }
    }
}

/// The answer word for the hourly cap.
pub(crate) const BUSY: &str = "busy";
/// The answer word for a log that cannot be written.
pub(crate) const LOG_FAILED: &str = "log_failed";

/// What a payload is, and its key, for the log line.
struct Checked {
    kind: &'static str,
    key: String,
}

/// The checks before signing (ADR-0105 §4; ruling Z15): a well-formed format-1 licence or
/// notice whose `kid` is `kid`.
fn check(payload: &[u8], kid: u8) -> Result<Checked, Refusal> {
    let opened = validate_payload(payload).map_err(|error| match error {
        LicenceError::NewerFormat => Refusal::NewerFormat,
        _ => Refusal::Damaged,
    })?;
    let (kind, payload_kid, key) = match opened {
        Opened::Licence(licence) => ("licence", licence.kid, licence.key),
        Opened::Notice(notice) => ("notice", notice.kid, notice.key),
    };
    if payload_kid != kid {
        return Err(Refusal::WrongKid);
    }
    Ok(Checked { kind, key })
}

/// A clock: UTC for what is written (the signer's log; the licence API's payloads and rows), a
/// monotonic instant for rolling windows (the signer's hourly cap; the API's rate limit and
/// per-key count), so changing the server's wall clock neither frees nor blocks places. Tests
/// inject their own.
pub trait Clock: Send + Sync {
    /// The time written in the log.
    fn now_utc(&self) -> OffsetDateTime;
    /// The instant the rolling hour is counted with.
    fn now(&self) -> Instant;
}

/// The system's clocks.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_utc(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }

    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// What the lock guards: the log and the instants of the signatures of the last hour, so the
/// cap check, the log line and the count are one step.
struct State {
    log: File,
    recent: VecDeque<Instant>,
}

/// The signer's work behind its socket: checks, the cap, the log, the signature.
pub struct SigningService {
    seed: [u8; 32],
    kid: u8,
    clock: Arc<dyn Clock>,
    state: Mutex<State>,
}

impl std::fmt::Debug for SigningService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningService")
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

impl SigningService {
    /// A service signing for `kid` with `seed`, appending to the log at `log` (created with mode
    /// 0600 when missing).
    pub fn new(
        seed: [u8; 32],
        kid: u8,
        log: &Path,
        clock: Arc<dyn Clock>,
    ) -> io::Result<SigningService> {
        let log = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(LOG_MODE)
            .open(log)?;
        Ok(SigningService {
            seed,
            kid,
            clock,
            state: Mutex::new(State {
                log,
                recent: VecDeque::with_capacity(HOURLY_CAP),
            }),
        })
    }

    /// The answer line, newline included, to one request line (newline included). The caller
    /// has already refused a line over [`MAX_LINE`].
    pub fn answer(&self, line: &[u8]) -> Vec<u8> {
        let answer = match self.answer_signature(line) {
            Ok(signature) => Answer {
                signature: Some(base32::encode(&signature)),
                error: None,
            },
            Err(refusal) => refusal_answer(refusal),
        };
        answer_line(&answer)
    }

    fn answer_signature(&self, line: &[u8]) -> Result<[u8; 64], Refusal> {
        let line = line.strip_suffix(b"\n").ok_or(Refusal::BadRequest)?;
        let request: Request = serde_json::from_slice(line).map_err(|_| Refusal::BadRequest)?;
        let payload = base32::decode(&request.payload).map_err(|_| Refusal::BadRequest)?;
        self.sign(&payload)
    }

    /// Checks `payload`, counts it against the cap, logs it and signs it. A refused payload
    /// is neither logged nor counted; a refusal for the cap is logged as one line without the
    /// payload; a signature whose log line cannot be written is not given.
    fn sign(&self, payload: &[u8]) -> Result<[u8; 64], Refusal> {
        let checked = check(payload, self.kid)?;
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let now = self.clock.now();
        while state
            .recent
            .front()
            .is_some_and(|signed| now.saturating_duration_since(*signed) >= WINDOW)
        {
            state.recent.pop_front();
        }
        let time = self.log_time()?;
        if state.recent.len() >= HOURLY_CAP {
            // Best effort: the refusal stands whether or not it could be logged.
            let _ = write_log_line(&mut state.log, &format!("{time} refused {BUSY}\n"));
            return Err(Refusal::Busy);
        }
        let signature = stb_licence::sign(&self.seed, payload);
        let line = format!(
            "{time} {} {} {}\n",
            checked.kind,
            checked.key,
            sha256_hex(payload)
        );
        write_log_line(&mut state.log, &line).map_err(|_| Refusal::LogFailed)?;
        state.recent.push_back(now);
        Ok(signature)
    }

    /// The clock's UTC time in whole seconds, as RFC 3339 (`2026-12-02T03:04:05Z`).
    fn log_time(&self) -> Result<String, Refusal> {
        self.clock
            .now_utc()
            .replace_nanosecond(0)
            .ok()
            .and_then(|time| time.format(&Rfc3339).ok())
            .ok_or(Refusal::LogFailed)
    }
}

/// Appends one line and makes it durable before the signature leaves the process.
fn write_log_line(log: &mut File, line: &str) -> io::Result<()> {
    log.write_all(line.as_bytes())?;
    log.sync_data()
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn refusal_answer(refusal: Refusal) -> Answer {
    Answer {
        signature: None,
        error: Some(refusal.word().into()),
    }
}

fn answer_line(answer: &Answer) -> Vec<u8> {
    // Two optional strings always serialise; the fallback is never reached.
    let mut line =
        serde_json::to_vec(answer).unwrap_or_else(|_| br#"{"error":"bad_request"}"#.to_vec());
    line.push(b'\n');
    line
}

/// Binds the signer's socket at `path` and gives it [`SOCKET_MODE`].
///
/// A socket file left by a stopped signer (nothing accepts on it) is replaced; a live socket or
/// any other file at `path` is an error and is left alone. The socket exists with the process's
/// umask for the moment between `bind` and the mode change: its directory (owned by the signer,
/// group `stb`, no access for others) is what keeps others out in that moment.
pub fn bind(path: &Path) -> io::Result<UnixListener> {
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        if !metadata.file_type().is_socket() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} exists and is not a socket", path.display()),
            ));
        }
        if UnixStream::connect(path).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!("a signer already listens on {}", path.display()),
            ));
        }
        std::fs::remove_file(path)?;
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, Permissions::from_mode(SOCKET_MODE))?;
    Ok(listener)
}

/// Accepts connections on `listener` for ever, one thread per connection, one request per
/// connection.
pub fn serve(listener: UnixListener, service: Arc<SigningService>) {
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let service = Arc::clone(&service);
                let spawned = std::thread::Builder::new()
                    .name("stb-signer-conn".into())
                    .spawn(move || handle(&stream, &service));
                if let Err(error) = spawned {
                    eprintln!("stb-signer: cannot start a connection thread: {error}");
                }
            }
            Err(error) => {
                eprintln!("stb-signer: accept failed: {error}");
                // Out of file descriptors and the like: do not spin.
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

/// Reads one line of at most [`MAX_LINE`] bytes, newline included, and writes one answer line.
/// A longer line, or one the client closed before its newline, is refused unread.
fn handle(stream: &UnixStream, service: &SigningService) {
    if stream.set_read_timeout(Some(IO_TIMEOUT)).is_err()
        || stream.set_write_timeout(Some(IO_TIMEOUT)).is_err()
    {
        return;
    }
    let mut line = Vec::new();
    let mut reader = BufReader::new(stream);
    if (&mut reader)
        .take(MAX_LINE as u64)
        .read_until(b'\n', &mut line)
        .is_err()
    {
        return;
    }
    let complete = line.ends_with(b"\n");
    let answer = if complete {
        service.answer(&line)
    } else {
        answer_line(&refusal_answer(Refusal::BadRequest))
    };
    let mut writer = stream;
    if writer.write_all(&answer).is_err() || complete {
        return;
    }
    // A socket closed with unread input resets the connection on Linux, and the client would
    // lose the answer. Read and drop what is left of an over-long line, bounded by size and by
    // the read timeout.
    let _ = writer.shutdown(std::net::Shutdown::Write);
    let _ = io::copy(&mut reader.take(DRAIN_LIMIT), &mut io::sink());
}

/// The most input read and dropped after refusing an over-long line.
const DRAIN_LIMIT: u64 = 64 * 1024;

/// Why a seed file could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum SeedError {
    #[error("cannot use the key file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(
        "the key file {path} has mode {mode:04o}; only 0400 or 0600 are accepted (no access for \
         group or others)"
    )]
    Mode { path: PathBuf, mode: u32 },
    #[error("the key file {0} does not hold a key as stb-signer keygen writes it")]
    Malformed(PathBuf),
    #[error("{0} already exists; keygen never overwrites a key file")]
    Exists(PathBuf),
    #[error("the operating system gave no random bytes: {0}")]
    Random(#[source] getrandom::Error),
}

/// Reads the seed `keygen` wrote: base32 of 32 bytes exactly as [`base32::encode`] writes it,
/// with or without one trailing newline, in a regular file of mode 0400 or 0600.
///
/// Any other mode is refused, even one that only adds execute: a file group or others can reach
/// is a key that may have been read, and a mode nobody expects is a mistake worth stopping for.
pub fn read_seed(path: &Path) -> Result<[u8; 32], SeedError> {
    let io_error = |source| SeedError::Io {
        path: path.to_owned(),
        source,
    };
    let file = File::open(path).map_err(io_error)?;
    let metadata = file.metadata().map_err(io_error)?;
    if !metadata.is_file() {
        return Err(SeedError::Malformed(path.to_owned()));
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode != 0o400 && mode != 0o600 {
        return Err(SeedError::Mode {
            path: path.to_owned(),
            mode,
        });
    }
    // A seed is 52 characters; read a little more so a longer file is seen as malformed.
    let mut text = String::new();
    file.take(64).read_to_string(&mut text).map_err(io_error)?;
    let body = text.strip_suffix('\n').unwrap_or(&text);
    base32::decode(body)
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes.as_slice()).ok())
        .filter(|seed| base32::encode(seed) == body)
        .ok_or_else(|| SeedError::Malformed(path.to_owned()))
}

/// Makes a new key: 32 bytes from the operating system's random source (ADR-0105 §8), written
/// to `path` as base32 and a newline with mode 0600, never over an existing file. Returns the
/// public key, the value the app builds in (ADR-0105 §5).
pub fn keygen(path: &Path) -> Result<[u8; 32], SeedError> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(SeedError::Random)?;
    let io_error = |source| SeedError::Io {
        path: path.to_owned(),
        source,
    };
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(SEED_MODE)
        .open(path)
        .map_err(|source| match source.kind() {
            io::ErrorKind::AlreadyExists => SeedError::Exists(path.to_owned()),
            _ => io_error(source),
        })?;
    // The mode given at creation is narrowed by the umask; set it exactly.
    file.set_permissions(Permissions::from_mode(SEED_MODE))
        .map_err(io_error)?;
    file.write_all(format!("{}\n", base32::encode(&seed)).as_bytes())
        .map_err(io_error)?;
    file.sync_all().map_err(io_error)?;
    Ok(stb_licence::public_key(&seed))
}

/// The options of `stb-signer serve`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServeOptions {
    /// `--key <file>`: the seed file.
    pub key: PathBuf,
    /// `--socket <path>`: where to listen.
    pub socket: PathBuf,
    /// `--log <file>`: where signatures are logged.
    pub log: PathBuf,
    /// `--kid <n>`: the key id payloads must name, 1 to 255; [`DEFAULT_KID`] when absent.
    pub kid: u8,
}

impl ServeOptions {
    /// Reads `--key`, `--socket`, `--log` (required) and `--kid` (optional), each at most once,
    /// in any order. Anything else is an error naming it.
    pub fn parse(args: &[&str]) -> Result<ServeOptions, String> {
        let (mut key, mut socket, mut log, mut kid) = (None, None, None, None);
        let mut rest = args.iter();
        while let Some(&flag) = rest.next() {
            let value = rest
                .next()
                .copied()
                .ok_or_else(|| format!("{flag} needs a value"))?;
            let slot = match flag {
                "--key" => &mut key,
                "--socket" => &mut socket,
                "--log" => &mut log,
                "--kid" => &mut kid,
                other => return Err(format!("unknown option {other}")),
            };
            if slot.replace(value).is_some() {
                return Err(format!("{flag} given twice"));
            }
        }
        let kid = match kid {
            None => DEFAULT_KID,
            Some(text) => text
                .parse::<u8>()
                .ok()
                .filter(|kid| *kid > 0)
                .ok_or_else(|| format!("--kid must be 1 to 255, not {text}"))?,
        };
        let required = |value: Option<&str>, flag: &str| {
            value
                .map(PathBuf::from)
                .ok_or_else(|| format!("{flag} is required"))
        };
        Ok(ServeOptions {
            key: required(key, "--key")?,
            socket: required(socket, "--socket")?,
            log: required(log, "--log")?,
            kid,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serve_options_read_every_flag_in_any_order() {
        let options =
            ServeOptions::parse(&["--log", "l", "--kid", "2", "--socket", "s", "--key", "k"])
                .unwrap();
        assert_eq!(
            options,
            ServeOptions {
                key: "k".into(),
                socket: "s".into(),
                log: "l".into(),
                kid: 2,
            }
        );
        let default = ServeOptions::parse(&["--key", "k", "--socket", "s", "--log", "l"]).unwrap();
        assert_eq!(default.kid, DEFAULT_KID);
    }

    #[test]
    fn serve_options_refuse_mistakes() {
        for args in [
            &["--key", "k", "--socket", "s"][..],
            &["--key", "k", "--socket", "s", "--log", "l", "--kid", "0"],
            &["--key", "k", "--socket", "s", "--log", "l", "--kid", "256"],
            &["--key", "k", "--key", "k2", "--socket", "s", "--log", "l"],
            &[
                "--key",
                "k",
                "--socket",
                "s",
                "--log",
                "l",
                "--verbose",
                "1",
            ],
            &["--key", "k", "--socket", "s", "--log"],
        ] {
            assert!(ServeOptions::parse(args).is_err(), "{args:?}");
        }
    }
}
