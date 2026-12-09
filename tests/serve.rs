//! Runs the real `stb-web serve` process.

#![cfg(unix)]

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn serve_exits_cleanly_on_sigterm() {
    let database_path =
        std::env::temp_dir().join(format!("stb-web-serve-test-{}.db", std::process::id()));
    remove_database(&database_path);
    let releases = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_stb-web"))
        .arg("serve")
        .env("STB_RELEASES_DIR", releases.path())
        .env("STB_BIND", "127.0.0.1:0")
        .env("STB_DATABASE_PATH", &database_path)
        .env("STB_BASE_URL", "http://localhost")
        .env("STB_WHATSAPP_NUMBER", "6281234567890")
        .env("STB_CONTACT_EMAIL", "kontak@example.test")
        .env("STB_SIGNER_SOCKET", "/nonexistent/stb-signer.sock")
        .env(
            "STB_LICENCE_PUBLIC_KEY",
            "041061050R3GG28A1C60T3GF208H44RM2MB1E60S38DHR78Y3WG0",
        )
        .env("RUST_LOG", "info")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("start stb-web");

    // Wait until the server says it is listening (EOF means it exited early).
    let stdout = child.stdout.take().unwrap();
    let listening = BufReader::new(stdout)
        .lines()
        .map_while(Result::ok)
        .any(|line| line.contains("listening"));
    assert!(listening, "server did not report that it is listening");
    let database_created = database_path.exists();

    let status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("run kill");
    assert!(status.success());

    let deadline = Instant::now() + Duration::from_secs(10);
    let exit = loop {
        if let Some(exit) = child.try_wait().unwrap() {
            break exit;
        }
        if Instant::now() > deadline {
            child.kill().unwrap();
            panic!("server did not stop within 10 s of SIGTERM");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    remove_database(&database_path);
    assert!(exit.success(), "expected a clean exit, got {exit:?}");
    assert!(database_created, "serve did not open the database");
}

/// Ruling W13: `serve` refuses to start, and says why, when `STB_RELEASES_DIR` is not an
/// existing directory; it opens no database.
#[test]
fn serve_refuses_a_missing_releases_dir() {
    let dir = tempfile::tempdir().unwrap();
    let database_path = dir.path().join("site.db");
    let not_a_dir = dir.path().join("file");
    std::fs::write(&not_a_dir, b"x").unwrap();
    for releases in [dir.path().join("missing"), not_a_dir] {
        let output = Command::new(env!("CARGO_BIN_EXE_stb-web"))
            .arg("serve")
            .env("STB_BIND", "127.0.0.1:0")
            .env("STB_DATABASE_PATH", &database_path)
            .env("STB_BASE_URL", "http://localhost")
            .env("STB_WHATSAPP_NUMBER", "6281234567890")
            .env("STB_CONTACT_EMAIL", "kontak@example.test")
            .env("STB_SIGNER_SOCKET", "/nonexistent/stb-signer.sock")
            .env(
                "STB_LICENCE_PUBLIC_KEY",
                "041061050R3GG28A1C60T3GF208H44RM2MB1E60S38DHR78Y3WG0",
            )
            .env("STB_RELEASES_DIR", &releases)
            .env("RUST_LOG", "info")
            .output()
            .expect("run stb-web");
        assert!(!output.status.success(), "{releases:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("STB_RELEASES_DIR"), "{stdout}");
        assert!(!stdout.contains("listening"), "{stdout}");
        assert!(!database_path.exists());
    }
}

/// Removes the SQLite file and its WAL companions.
fn remove_database(path: &std::path::Path) {
    for suffix in ["", "-wal", "-shm"] {
        let mut file = path.as_os_str().to_owned();
        file.push(suffix);
        let _ = std::fs::remove_file(file);
    }
}
