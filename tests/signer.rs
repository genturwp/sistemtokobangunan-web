//! `stb-signer`, the only holder of the licence key (ADR-0004, ADR-0105 §4–§5; plan 27 Task 5).
//!
//! Each test runs a real signer on a temporary Unix socket and talks to it through
//! [`SocketSigner`], the client the website uses.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use stb_licence::{
    LicenceEdition, LicenceKey, LicencePayload, NoticeKind, NoticePayload, Opened, PartKind,
    PublicKeyEntry, base32, fingerprint_part, open, public_key, seal,
};
use stb_web::signer::{
    self, Clock, HOURLY_CAP, MAX_LINE, SOCKET_MODE, SeedError, ServeLimits, SignatureLog, Signer,
    SignerError, SigningService, SocketSigner, SystemClock, TestSigner,
};
use tempfile::TempDir;
use time::macros::{date, datetime};
use time::{Duration as TimeDuration, OffsetDateTime};

/// The test seed. Never a production key.
const SEED: [u8; 32] = [7; 32];

fn key() -> LicenceKey {
    LicenceKey::from_random([3; 12])
}

fn licence(kid: u8) -> LicencePayload {
    let edition = LicenceEdition::Standard;
    LicencePayload {
        v: 1,
        kid,
        key: key().as_str().to_owned(),
        store: "TB Maju Jaya".into(),
        edition,
        flags: edition
            .standard_flags()
            .iter()
            .map(|flag| (*flag).to_owned())
            .collect(),
        max_users: edition.max_users(),
        devices: edition.devices(),
        issued: datetime!(2026-12-02 03:04:05 UTC),
        update_until: date!(2027 - 12 - 02),
        act: 41,
        fp: [
            fingerprint_part(PartKind::MachineGuid, "guid"),
            fingerprint_part(PartKind::VolumeSerial, "vol"),
        ],
    }
}

fn licence_bytes() -> Vec<u8> {
    serde_json::to_vec(&licence(1)).unwrap()
}

fn notice_bytes() -> Vec<u8> {
    serde_json::to_vec(&NoticePayload {
        v: 1,
        kid: 1,
        kind: NoticeKind::Moved,
        key: key().as_str().to_owned(),
        act: 41,
        at: datetime!(2026-12-02 03:04:05 UTC),
    })
    .unwrap()
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn test_keys() -> [PublicKeyEntry; 1] {
    [PublicKeyEntry {
        kid: 1,
        key: public_key(&SEED),
    }]
}

/// A clock the test moves by hand.
struct TestClock {
    start: Instant,
    offset: Mutex<Duration>,
}

impl TestClock {
    fn new() -> Arc<TestClock> {
        Arc::new(TestClock {
            start: Instant::now(),
            offset: Mutex::new(Duration::ZERO),
        })
    }

    fn advance(&self, by: Duration) {
        *self.offset.lock().unwrap() += by;
    }

    fn offset(&self) -> Duration {
        *self.offset.lock().unwrap()
    }
}

impl Clock for TestClock {
    fn now_utc(&self) -> OffsetDateTime {
        datetime!(2026-12-02 03:00:00 UTC)
            + TimeDuration::try_from(self.offset()).unwrap()
            + TimeDuration::nanoseconds(123_456_789)
    }

    fn now(&self) -> Instant {
        self.start + self.offset()
    }
}

/// A short temporary directory: a Unix socket path must stay under about 100 bytes on macOS.
fn short_dir() -> TempDir {
    tempfile::Builder::new()
        .prefix("sg")
        .tempdir_in("/tmp")
        .unwrap()
}

/// A signer serving on a socket in its own temporary directory.
struct Running {
    dir: TempDir,
    socket: PathBuf,
    log: PathBuf,
}

impl Running {
    fn client(&self) -> SocketSigner {
        SocketSigner::new(&self.socket)
    }

    fn log_text(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    /// Sends `line` as it is and returns the raw answer line.
    fn raw(&self, line: &[u8]) -> String {
        let mut stream = UnixStream::connect(&self.socket).unwrap();
        stream.write_all(line).unwrap();
        let mut answer = String::new();
        BufReader::new(stream).read_line(&mut answer).unwrap();
        answer
    }
}

fn start(clock: Arc<dyn Clock>) -> Running {
    let dir = short_dir();
    let socket = dir.path().join("s");
    let log = dir.path().join("log");
    let service = Arc::new(SigningService::new(SEED, 1, &log, clock).unwrap());
    let listener = signer::bind(&socket).unwrap();
    std::thread::spawn(move || signer::serve(listener, service));
    Running { dir, socket, log }
}

/// A signer with the system clock and the given connection limits.
fn start_with(limits: ServeLimits) -> Running {
    let dir = short_dir();
    let socket = dir.path().join("s");
    let log = dir.path().join("log");
    let service = Arc::new(SigningService::new(SEED, 1, &log, Arc::new(SystemClock)).unwrap());
    let listener = signer::bind(&socket).unwrap();
    std::thread::spawn(move || signer::serve_with(listener, service, limits));
    Running { dir, socket, log }
}

/// The request line for `payload`.
fn request_line(payload: &[u8]) -> String {
    format!("{{\"payload\":\"{}\"}}\n", base32::encode(payload))
}

/// Reads what the signer sends back until it closes: empty when it closed without answering
/// (or reset the connection).
fn read_all(stream: &mut UnixStream) -> String {
    // macOS refuses the option (EINVAL) once the peer has closed; the read then ends at once.
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut answer = String::new();
    match stream.read_to_string(&mut answer) {
        Ok(_) => answer,
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => String::new(),
        Err(error) => panic!("{error}"),
    }
}

fn start_now() -> Running {
    start(Arc::new(SystemClock))
}

#[test]
fn signs_a_valid_licence() {
    let running = start_now();
    let payload = licence_bytes();

    let signature = running.client().sign(&payload).unwrap();

    let opened = open(&seal(&payload, &signature), &test_keys()).unwrap();
    assert_eq!(opened, Opened::Licence(licence(1)));
}

#[test]
fn signs_a_valid_notice() {
    let running = start_now();
    let payload = notice_bytes();

    let signature = running.client().sign(&payload).unwrap();

    assert!(matches!(
        open(&seal(&payload, &signature), &test_keys()),
        Ok(Opened::Notice(_))
    ));
}

#[test]
fn refuses_a_malformed_payload() {
    let running = start_now();
    let client = running.client();
    let mut newer = licence(1);
    newer.v = 2;
    let refused: Vec<Vec<u8>> = vec![
        b"not json".to_vec(),
        b"{}".to_vec(),
        // Valid JSON, but not a licence: the store name is blank.
        serde_json::to_vec(&LicencePayload {
            store: " ".into(),
            ..licence(1)
        })
        .unwrap(),
        // Another signer's key id (ruling Z15).
        serde_json::to_vec(&licence(2)).unwrap(),
        // A later format: this signer signs format 1 only.
        serde_json::to_vec(&newer).unwrap(),
    ];

    for payload in refused {
        let result = client.sign(&payload);
        assert!(
            matches!(result, Err(SignerError::Refused(_))),
            "{}: {result:?}",
            String::from_utf8_lossy(&payload)
        );
    }

    assert_eq!(running.log_text(), "", "a refused payload logs nothing");
}

#[test]
fn refuses_a_line_that_is_not_a_request() {
    let running = start_now();
    let long = format!("{{\"payload\":\"{}\"}}\n", "0".repeat(MAX_LINE));
    let payload = base32::encode(&licence_bytes());

    for line in [
        "hello\n".to_owned(),
        "{\"payload\":\"U*\"}\n".to_owned(),
        format!("{{\"payload\":\"{payload}\",\"extra\":1}}\n"),
        long,
    ] {
        let answer = running.raw(line.as_bytes());
        assert!(answer.contains("\"error\""), "{answer}");
        assert!(!answer.contains("signature"), "{answer}");
    }
    assert_eq!(running.log_text(), "");
}

#[test]
fn accepts_a_line_just_under_the_cap() {
    // The cap is on the whole line, newline included: a licence is far below it.
    let running = start_now();
    let payload = base32::encode(&licence_bytes());
    let line = format!("{{\"payload\":\"{payload}\"}}\n");
    assert!(line.len() < MAX_LINE);

    let answer = running.raw(line.as_bytes());

    assert!(answer.starts_with("{\"signature\":\""), "{answer}");
}

#[test]
fn a_line_of_exactly_max_line_is_read_and_one_byte_more_is_refused() {
    let running = start_now();
    let request = request_line(&licence_bytes());
    let request = request.trim_end_matches('\n');
    // JSON allows trailing spaces: pad the request to the exact length, newline included.
    let padded = |length: usize| {
        let mut line = request.to_owned();
        line.push_str(&" ".repeat(length - request.len() - 1));
        line.push('\n');
        assert_eq!(line.len(), length);
        line
    };

    let answer = running.raw(padded(MAX_LINE).as_bytes());
    assert!(answer.starts_with("{\"signature\":\""), "{answer}");

    let answer = running.raw(padded(MAX_LINE + 1).as_bytes());
    assert_eq!(answer, "{\"error\":\"bad_request\"}\n");
    assert_eq!(
        running.log_text().lines().count(),
        1,
        "only the signature is logged"
    );
}

#[test]
fn logs_every_signature() {
    let clock = TestClock::new();
    let running = start(clock.clone());
    let client = running.client();
    let licence = licence_bytes();
    let notice = notice_bytes();

    client.sign(&licence).unwrap();
    clock.advance(Duration::from_secs(61));
    client.sign(&notice).unwrap();

    let log = running.log_text();
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(
        lines,
        [
            // Ruling Z20-8: the edition (or the notice's kind) and `act` too.
            format!(
                "2026-12-02T03:00:00Z licence {} standard 41 {}",
                key().as_str(),
                sha256_hex(&licence)
            ),
            format!(
                "2026-12-02T03:01:01Z notice {} moved 41 {}",
                key().as_str(),
                sha256_hex(&notice)
            ),
        ]
    );
    // Never the payload (in any form) or the seed.
    for secret in [
        base32::encode(&licence),
        base32::encode(&notice),
        String::from_utf8(licence.clone()).unwrap(),
        "TB Maju Jaya".to_owned(),
        base32::encode(&SEED),
    ] {
        assert!(!log.contains(&secret), "the log holds {secret}");
    }
}

#[test]
fn refuses_the_121st_in_an_hour() {
    let clock = TestClock::new();
    let running = start(clock.clone());
    let client = running.client();
    let payload = licence_bytes();

    // One signature at the start, the rest 30 minutes later.
    client.sign(&payload).unwrap();
    clock.advance(Duration::from_secs(30 * 60));
    for _ in 1..HOURLY_CAP {
        client.sign(&payload).unwrap();
    }
    assert_eq!(HOURLY_CAP, 120);

    // The 121st within the hour is refused and logged once, without the payload, with the count
    // of refusals since the last such line.
    assert!(matches!(client.sign(&payload), Err(SignerError::Busy)));
    let log = running.log_text();
    assert_eq!(log.lines().count(), HOURLY_CAP + 1);
    let last = log.lines().last().unwrap();
    assert_eq!(last, "2026-12-02T03:30:00Z refused busy 1");

    // An hour after the first signature, one place is free again, and only one.
    clock.advance(Duration::from_secs(30 * 60));
    client.sign(&payload).unwrap();
    assert!(matches!(client.sign(&payload), Err(SignerError::Busy)));
}

#[test]
fn a_refused_payload_takes_no_place_under_the_cap() {
    let running = start(TestClock::new());
    let client = running.client();
    let payload = licence_bytes();
    let other_kid = serde_json::to_vec(&licence(2)).unwrap();

    for _ in 1..HOURLY_CAP {
        client.sign(&payload).unwrap();
    }
    for _ in 0..5 {
        assert!(matches!(
            client.sign(&other_kid),
            Err(SignerError::Refused(_))
        ));
        assert!(matches!(client.sign(b"{}"), Err(SignerError::Refused(_))));
    }

    // The 120th signature still has its place; the 121st does not.
    client.sign(&payload).unwrap();
    assert!(matches!(client.sign(&payload), Err(SignerError::Busy)));
}

#[test]
fn refused_busy_lines_come_at_most_once_a_minute_with_their_count() {
    let clock = TestClock::new();
    let running = start(clock.clone());
    let client = running.client();
    let payload = licence_bytes();
    for _ in 0..HOURLY_CAP {
        client.sign(&payload).unwrap();
    }
    let busy = || assert!(matches!(client.sign(&payload), Err(SignerError::Busy)));
    let lines = || {
        running
            .log_text()
            .lines()
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };

    // The first refusal is logged at once.
    busy();
    assert_eq!(lines().len(), HOURLY_CAP + 1);
    assert_eq!(lines()[HOURLY_CAP], "2026-12-02T03:00:00Z refused busy 1");

    // Within the minute the refusals are counted, not logged.
    busy();
    busy();
    clock.advance(Duration::from_secs(59));
    busy();
    assert_eq!(lines().len(), HOURLY_CAP + 1);

    // A minute after the last line, the next refusal logs the four since it.
    clock.advance(Duration::from_secs(1));
    busy();
    assert_eq!(lines().len(), HOURLY_CAP + 2);
    assert_eq!(
        lines()[HOURLY_CAP + 1],
        "2026-12-02T03:01:00Z refused busy 4"
    );
}

#[test]
fn a_line_still_incomplete_at_the_deadline_is_dropped_unanswered() {
    let running = start_with(ServeLimits {
        line_deadline: Duration::from_secs(1),
        max_connections: 32,
    });
    let line = request_line(&licence_bytes());
    let bytes = line.as_bytes();

    // Each piece comes well within the deadline of the one before, but the whole line takes
    // longer than the deadline: one deadline for the line, not one per read.
    let mut stream = UnixStream::connect(&running.socket).unwrap();
    let pieces = bytes.chunks(bytes.len().div_ceil(5));
    for piece in pieces {
        // The signer may already have closed: a failed write is part of what is tested.
        let _ = stream.write_all(piece);
        std::thread::sleep(Duration::from_millis(400));
    }

    let answer = read_all(&mut stream);
    assert!(!answer.contains("signature"), "{answer}");
    assert_eq!(running.log_text(), "", "nothing was signed");

    // A line sent at once is still answered.
    let answer = running.raw(bytes);
    assert!(answer.starts_with("{\"signature\":\""), "{answer}");
}

#[test]
fn connections_beyond_the_cap_are_closed_at_once() {
    let running = start_with(ServeLimits {
        line_deadline: Duration::from_secs(3),
        max_connections: 2,
    });
    let line = request_line(&licence_bytes());

    // Two connections that send nothing hold both places until the deadline.
    let idle: Vec<UnixStream> = (0..2)
        .map(|_| UnixStream::connect(&running.socket).unwrap())
        .collect();
    std::thread::sleep(Duration::from_millis(300));

    let started = Instant::now();
    let mut third = UnixStream::connect(&running.socket).unwrap();
    let _ = third.write_all(line.as_bytes());
    let answer = read_all(&mut third);
    assert_eq!(answer, "", "closed without an answer");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "closed at once, not at the deadline: {:?}",
        started.elapsed()
    );
    assert_eq!(running.log_text(), "");

    // Once the idle clients go, their places are free again.
    drop(idle);
    let signed = (0..30).any(|_| {
        std::thread::sleep(Duration::from_millis(100));
        let mut stream = UnixStream::connect(&running.socket).unwrap();
        let _ = stream.write_all(line.as_bytes());
        read_all(&mut stream).starts_with("{\"signature\":\"")
    });
    assert!(signed, "a place came free");
}

/// A log the test can make fail, holding its lines in memory.
#[derive(Clone, Default)]
struct SwitchLog {
    failing: Arc<AtomicBool>,
    lines: Arc<Mutex<Vec<String>>>,
}

impl SignatureLog for SwitchLog {
    fn append(&mut self, line: &str) -> io::Result<()> {
        if self.failing.load(Ordering::SeqCst) {
            return Err(io::Error::other("disk full"));
        }
        self.lines.lock().unwrap().push(line.to_owned());
        Ok(())
    }
}

#[test]
fn no_log_line_no_signature() {
    let log = SwitchLog::default();
    log.failing.store(true, Ordering::SeqCst);
    let service = SigningService::with_log(SEED, 1, Box::new(log.clone()), Arc::new(SystemClock));
    let line = request_line(&licence_bytes());

    let answer = service.answer(line.as_bytes());
    assert_eq!(answer, b"{\"error\":\"log_failed\"}\n");
    assert!(log.lines.lock().unwrap().is_empty());

    // Once the log can be written, the same request is signed and logged.
    log.failing.store(false, Ordering::SeqCst);
    let answer = String::from_utf8(service.answer(line.as_bytes())).unwrap();
    assert!(answer.starts_with("{\"signature\":\""), "{answer}");
    assert_eq!(log.lines.lock().unwrap().len(), 1);
}

#[test]
fn socket_is_group_readable_only() {
    let running = start_now();

    let mode = std::fs::metadata(&running.socket)
        .unwrap()
        .permissions()
        .mode();

    assert_eq!(mode & 0o777, 0o660);
    assert_eq!(SOCKET_MODE, 0o660);
}

#[test]
fn bind_replaces_a_stale_socket_but_not_a_live_one() {
    let running = start_now();

    // A second signer on the same path while the first runs is refused.
    assert!(signer::bind(&running.socket).is_err());

    // A file that is not a socket is never removed.
    let file = running.dir.path().join("f");
    std::fs::write(&file, b"x").unwrap();
    assert!(signer::bind(&file).is_err());
    assert_eq!(std::fs::read(&file).unwrap(), b"x");

    // A socket nobody listens on (left by a stopped signer) is replaced.
    let stale = running.dir.path().join("old");
    drop(std::os::unix::net::UnixListener::bind(&stale).unwrap());
    assert!(signer::bind(&stale).is_ok());
}

#[test]
fn bind_leaves_a_socket_it_cannot_tell_is_stale() {
    let dir = short_dir();
    let socket = dir.path().join("s");
    drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
    // Connecting fails with "permission denied", not "refused": nobody can tell whether a
    // signer listens, so the file stays and the start fails (ruling Z20-2).
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o000)).unwrap();
    assert_eq!(
        UnixStream::connect(&socket).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );

    let result = signer::bind(&socket);

    assert!(result.is_err());
    assert!(
        std::fs::symlink_metadata(&socket).is_ok(),
        "the file is still there"
    );
}

#[test]
fn an_unreachable_signer_is_unavailable_not_refused() {
    let dir = short_dir();
    let client = SocketSigner::new(dir.path().join("none"));

    let result = client.sign(&licence_bytes());

    assert!(
        matches!(result, Err(SignerError::Unavailable(_))),
        "{result:?}"
    );
    assert!(result.unwrap_err().is_unavailable());
}

#[test]
fn keygen_writes_a_private_seed_and_returns_its_public_key() {
    let dir = short_dir();
    let file = dir.path().join("seed");

    let public = signer::keygen(&file).unwrap();

    let mode = std::fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let seed = signer::read_seed(&file).unwrap();
    assert_eq!(public_key(&seed), public);
    let text = std::fs::read_to_string(&file).unwrap();
    assert_eq!(text, format!("{}\n", base32::encode(&seed)));
    // Two runs never give the same seed.
    let other = dir.path().join("seed2");
    assert_ne!(signer::keygen(&other).unwrap(), public);
}

#[test]
fn keygen_refuses_to_overwrite() {
    let dir = short_dir();
    let file = dir.path().join("seed");
    std::fs::write(&file, b"keep me").unwrap();

    let result = signer::keygen(&file);

    assert!(matches!(result, Err(SeedError::Exists(_))), "{result:?}");
    assert_eq!(std::fs::read(&file).unwrap(), b"keep me");
}

fn seed_file(dir: &Path, name: &str, text: &str, mode: u32) -> PathBuf {
    let file = dir.join(name);
    std::fs::write(&file, text).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
    file
}

#[test]
fn read_seed_takes_only_a_private_well_formed_file() {
    let dir = short_dir();
    let text = base32::encode(&SEED);

    for (name, body, mode) in [
        ("a", text.clone(), 0o400),
        ("b", format!("{text}\n"), 0o600),
    ] {
        let file = seed_file(dir.path(), name, &body, mode);
        assert_eq!(signer::read_seed(&file).unwrap(), SEED, "{name}");
    }

    for (name, mode) in [("c", 0o640), ("d", 0o604), ("e", 0o644), ("f", 0o700)] {
        let file = seed_file(dir.path(), name, &text, mode);
        let result = signer::read_seed(&file);
        assert!(
            matches!(result, Err(SeedError::Mode { .. })),
            "{name}: {result:?}"
        );
    }

    for (name, body) in [
        ("g", text[..51].to_owned()),
        ("h", format!("{text}0")),
        ("i", text.to_lowercase()),
        ("j", format!("{text}\n\n")),
        ("k", format!(" {text}")),
        ("l", String::new()),
    ] {
        let file = seed_file(dir.path(), name, &body, 0o600);
        let result = signer::read_seed(&file);
        assert!(
            matches!(result, Err(SeedError::Malformed(_))),
            "{name}: {result:?}"
        );
    }

    let result = signer::read_seed(&dir.path().join("missing"));
    assert!(matches!(result, Err(SeedError::Io { .. })), "{result:?}");
}

#[test]
fn test_signer_signs_and_refuses_as_the_real_one() {
    let signer = TestSigner { seed: SEED };
    let payload = licence_bytes();

    let signature = signer.sign(&payload).unwrap();
    assert!(open(&seal(&payload, &signature), &test_keys()).is_ok());

    let other_kid = serde_json::to_vec(&licence(2)).unwrap();
    assert!(matches!(
        signer.sign(&other_kid),
        Err(SignerError::Refused(_))
    ));
    assert!(matches!(signer.sign(b"{}"), Err(SignerError::Refused(_))));
}

#[test]
fn the_signer_type_is_shared_between_threads() {
    fn shared<T: Send + Sync + 'static>(_: &T) {}
    let signer: Arc<dyn Signer> = Arc::new(SocketSigner::new("/nowhere"));
    shared(&signer);
}

#[test]
fn an_oversized_payload_is_refused_not_unavailable() {
    let running = start_now();

    let result = running.client().sign(&vec![b' '; MAX_LINE]);

    assert!(matches!(result, Err(SignerError::Refused(_))), "{result:?}");
    assert_eq!(running.log_text(), "");
}
