//! `stb-web` binary: `serve`, the owner's commands `waitlist-export` and `backup`, the
//! licence server commands `licence-*` (ADR-0105 §6) and the back-office account commands
//! `admin-*` (ADR-0124 §1), and the daily lead cleanup `lead-expire` (ADR-0126 §5). See
//! [`USAGE`].

use std::io::{self, BufRead as _, IsTerminal as _, Write as _};
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::sync::Arc;

use stb_web::admin_cli::{self, LicenceCommand, Prompt};
use stb_web::auth::totp;
use stb_web::config::{self, Config};
use stb_web::db::Db;
use stb_web::licence::How;
use stb_web::licence::rules::Decision;
use stb_web::signer::{Clock, SocketSigner, SystemClock};
use stb_web::web::licence_api::LicenceApi;
use stb_web::web::{AppState, Limits, router};
use time::OffsetDateTime;
use tracing_subscriber::EnvFilter;

const USAGE: &str = "usage: stb-web serve
       stb-web waitlist-export <file.csv>
       stb-web backup <dest.db>
       stb-web lead-expire
       stb-web licence-create --edition <lite|standard|pro> --store <name> [--buyer <name>]
                              [--whatsapp <no>] [--update-until YYYY-MM-DD]
       stb-web licence-show <key>
       stb-web licence-change <key> [--edition <lite|standard|pro>] [--update-until YYYY-MM-DD]
       stb-web licence-block <key>
       stb-web licence-unblock <key>
       stb-web licence-sign-request <code> <out.lic> [--force]
       stb-web licence-open <file>
       stb-web admin-create <username>
       stb-web admin-reset-password <username>
       stb-web admin-reset-totp <username>";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["serve"] => {
            init_tracing(false);
            serve()
        }
        ["waitlist-export", file] => {
            init_tracing(true);
            waitlist_export(Path::new(file))
        }
        ["backup", dest] => {
            init_tracing(true);
            backup(Path::new(dest))
        }
        ["lead-expire"] => {
            init_tracing(true);
            lead_expire()
        }
        [name, ..] if name.starts_with("licence-") => {
            init_tracing(true);
            licence(&args.iter().map(String::as_str).collect::<Vec<_>>())
        }
        [
            command @ ("admin-create" | "admin-reset-password" | "admin-reset-totp"),
            username,
        ] => {
            init_tracing(true);
            account(command, username)
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// Logs go to stdout for the server, and to stderr for the owner's commands, whose stdout
/// carries only their one-line result.
fn init_tracing(to_stderr: bool) {
    let builder = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()));
    if to_stderr {
        builder.with_writer(std::io::stderr).init();
    } else {
        builder.with_writer(std::io::stdout).init();
    }
}

/// Opens the existing database named by `STB_DATABASE_PATH` (applying migrations) for an owner
/// command; a missing file is an error, never a new empty database.
fn open_database_from_env() -> Result<Db, String> {
    let path = config::database_path_from_env()
        .map_err(|error| format!("cannot read configuration: {error}"))?;
    admin_cli::open_existing_database(&path).map_err(|error| error.to_string())
}

/// `waitlist-export <file.csv>`: prints the row count and file name, never lead data.
fn waitlist_export(file: &Path) -> ExitCode {
    let result = open_database_from_env()
        .and_then(|db| admin_cli::waitlist_export(&db, file).map_err(|error| error.to_string()));
    match result {
        Ok(rows) => {
            println!("exported {rows} rows to {}", file.display());
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

/// `backup <dest.db>`: refuses an existing destination; prints the file name on success.
fn backup(dest: &Path) -> ExitCode {
    let result = open_database_from_env()
        .and_then(|db| admin_cli::backup(&db, dest).map_err(|error| error.to_string()));
    match result {
        Ok(()) => {
            println!("backup written to {}", dest.display());
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

/// `lead-expire`: deletes the leads past retention; prints only `deleted N leads`.
fn lead_expire() -> ExitCode {
    let result = open_database_from_env().and_then(|db| {
        admin_cli::lead_expire(&db, OffsetDateTime::now_utc()).map_err(|error| error.to_string())
    });
    match result {
        Ok(deleted) => {
            println!("deleted {deleted} leads");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

/// A licence server command (ADR-0105 §6): wrong arguments print the usage with exit 2; a
/// refusal or failure goes to stderr with exit 1. `licence-create` prints only the key on
/// stdout (its description goes to stderr); the others print their result on stdout.
fn licence(args: &[&str]) -> ExitCode {
    let command = match LicenceCommand::parse(args) {
        Ok(command) => command,
        Err(error) => {
            eprintln!("error: {error}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run_licence(command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run_licence(command: LicenceCommand) -> Result<(), String> {
    let now = OffsetDateTime::now_utc();
    // `licence-open` needs only the public key: no database, no signer.
    if let LicenceCommand::Open(file) = &command {
        let public_key = config::licence_public_key_from_env()
            .map_err(|error| format!("cannot read configuration: {error}"))?;
        let text = admin_cli::licence_open(file, &public_key).map_err(|e| e.to_string())?;
        print!("{text}");
        return Ok(());
    }
    // A past update-until is most likely a typo: warn, and go on (ruling Z25).
    let update_until = match &command {
        LicenceCommand::Create(options) => options.update_until,
        LicenceCommand::Change { update_until, .. } => *update_until,
        _ => None,
    };
    if let Some(warning) =
        update_until.and_then(|date| admin_cli::past_update_until_warning(date, now))
    {
        eprintln!("{warning}");
    }
    // The signer's settings are read before anything is opened or written.
    let signer = match &command {
        LicenceCommand::SignRequest { .. } => Some(
            config::signer_from_env()
                .map_err(|error| format!("cannot read configuration: {error}"))?,
        ),
        _ => None,
    };
    let db = open_database_from_env()?;
    let failed = |error: admin_cli::AdminError| error.to_string();
    match command {
        LicenceCommand::Create(options) => {
            let key = admin_cli::new_licence_key().map_err(failed)?;
            let row = admin_cli::licence_create(&db, &options, key, now).map_err(failed)?;
            println!("{}", row.key.as_str());
            eprintln!(
                "created a {} key for {:?}, update until {}",
                row.edition.code(),
                row.store_name,
                row.update_until
            );
        }
        LicenceCommand::Show(key) => {
            print!(
                "{}",
                admin_cli::licence_show(&db, &key, now).map_err(failed)?
            );
        }
        LicenceCommand::Change {
            key,
            edition,
            update_until,
        } => {
            let row =
                admin_cli::licence_change(&db, &key, edition, update_until, now).map_err(failed)?;
            println!(
                "{}: edition {}, update until {}; the store gets the new licence at its next \
                 daily check or 'Perbarui lisensi'",
                row.key.as_str(),
                row.edition.code(),
                row.update_until
            );
        }
        LicenceCommand::Block(key) => {
            let (row, newly) = admin_cli::licence_block(&db, &key, now).map_err(failed)?;
            let at = admin_cli::shown_time(row.blocked_at);
            if newly {
                println!(
                    "{}: blocked at {at}; its PC gets a blocked notice at its next daily check",
                    row.key.as_str()
                );
            } else {
                println!("{}: already blocked at {at}", row.key.as_str());
            }
        }
        LicenceCommand::SignRequest { code, out, force } => {
            let (socket, public_key) = signer.ok_or("the signer's settings were not read")?;
            let signer = SocketSigner::new(&socket);
            let signed =
                admin_cli::licence_sign_request(&db, &signer, &public_key, &code, &out, force, now)
                    .map_err(failed)?;
            println!(
                "licence written to {}: {} act {} ({})",
                out.display(),
                signed.key.as_str(),
                signed.act,
                match (signed.decision, signed.how) {
                    (Decision::SamePc { .. }, _) => "the same PC, nothing counted",
                    (Decision::First, _) => "the first activation, not counted",
                    (_, How::Support) => "a move beyond the limit, as support",
                    _ => "a move, counted",
                }
            );
        }
        LicenceCommand::Unblock(key) => {
            let (row, cleared) = admin_cli::licence_unblock(&db, &key, now).map_err(failed)?;
            match cleared {
                Some(at) => println!(
                    "{}: unblocked (was blocked at {}); its PC, if one is activated, gets a new \
                     licence at its next daily check or 'Perbarui lisensi'",
                    row.key.as_str(),
                    admin_cli::shown_time(Some(at))
                ),
                None => println!("{}: not blocked; nothing changed", row.key.as_str()),
            }
        }
        // Answered above, before the database is opened.
        LicenceCommand::Open(_) => {}
    }
    Ok(())
}

/// A back-office account command (ADR-0124 §1): prompts and messages go to stderr, the TOTP
/// secret to stdout; a refusal or failure goes to stderr with exit 1.
fn account(command: &str, username: &str) -> ExitCode {
    match run_account(command, username) {
        Ok(message) => {
            eprintln!("{message}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run_account(command: &str, username: &str) -> Result<String, String> {
    let db = open_database_from_env()?;
    let now = OffsetDateTime::now_utc();
    let mut prompt = TerminalPrompt;
    let mut out = io::stdout();
    let failed = |error: admin_cli::AdminError| error.to_string();
    let new_secret = || {
        totp::new_secret()
            .map_err(|error| format!("the operating system gave no random bytes: {error}"))
    };
    match command {
        "admin-create" => {
            admin_cli::admin_create(&db, username, new_secret()?, &mut prompt, &mut out, now)
                .map_err(failed)?;
            Ok(format!("account {username} created"))
        }
        "admin-reset-password" => {
            admin_cli::admin_reset_password(&db, username, &mut prompt, now).map_err(failed)?;
            Ok(format!(
                "password of {username} changed; its sessions are ended"
            ))
        }
        _ => {
            admin_cli::admin_reset_totp(&db, username, new_secret()?, &mut prompt, &mut out, now)
                .map_err(failed)?;
            Ok(format!(
                "authenticator key of {username} changed; its sessions are ended"
            ))
        }
    }
}

/// The account commands' prompts on the terminal (ruling W1): labels on stderr, answers from
/// stdin. A password is read with echo off (`stty -echo`), turned back on afterwards, also on
/// error. When stdin is not a terminal, plain lines are read, so a script can answer.
struct TerminalPrompt;

impl Prompt for TerminalPrompt {
    fn secret(&mut self, label: &str) -> io::Result<String> {
        if !io::stdin().is_terminal() {
            return self.line(label);
        }
        show(label)?;
        let line = {
            let _echo_off = EchoOff::new()?;
            read_line()
        };
        // The typed newline was not echoed.
        eprintln!();
        line
    }

    fn line(&mut self, label: &str) -> io::Result<String> {
        show(label)?;
        read_line()
    }
}

fn show(label: &str) -> io::Result<()> {
    let mut stderr = io::stderr();
    stderr.write_all(label.as_bytes())?;
    stderr.flush()
}

/// One line of stdin without its line ending; the end of input is an error.
fn read_line() -> io::Result<String> {
    let mut line = String::new();
    if io::stdin().lock().read_line(&mut line)? == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "no more input",
        ));
    }
    if line.ends_with('\n') {
        line.pop();
        if line.ends_with('\r') {
            line.pop();
        }
    }
    Ok(line)
}

/// Terminal echo off while it lives; `stty echo` again when dropped.
struct EchoOff;

impl EchoOff {
    fn new() -> io::Result<EchoOff> {
        stty("-echo")?;
        Ok(EchoOff)
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        if let Err(error) = stty("echo") {
            eprintln!("warning: cannot turn the terminal echo back on ({error}); run `stty echo`");
        }
    }
}

/// Runs `stty <setting>` on the terminal of stdin (inherited).
fn stty(setting: &str) -> io::Result<()> {
    let status = Command::new("stty")
        .arg(setting)
        .stdin(Stdio::inherit())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("stty {setting} failed: {status}")))
    }
}

fn serve() -> ExitCode {
    let config = match Config::from_env() {
        Ok(config) => config,
        Err(error) => {
            tracing::error!(%error, "cannot read configuration");
            return ExitCode::FAILURE;
        }
    };

    // Ruling W13: the installers' folder must exist before the server starts.
    if !config.releases_dir.is_dir() {
        tracing::error!(
            path = %config.releases_dir.display(),
            "STB_RELEASES_DIR is not an existing directory; create it before starting"
        );
        return ExitCode::FAILURE;
    }

    let db = match Db::open(&config.database_path) {
        Ok(db) => db,
        Err(error) => {
            tracing::error!(%error, path = %config.database_path.display(), "cannot open the database");
            return ExitCode::FAILURE;
        }
    };

    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(error) => {
            tracing::error!(%error, "cannot start the async runtime");
            return ExitCode::FAILURE;
        }
    };

    match runtime.block_on(run(config, db)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(%error, "server stopped with an error");
            ExitCode::FAILURE
        }
    }
}

async fn run(config: Config, db: Db) -> std::io::Result<()> {
    let bind = config.bind;
    // The licence key stays with `stb-signer`; the website only asks it over its socket
    // (ADR-0004, ADR-0105 §4). Never a `TestSigner` here (plan 27 ruling Z19).
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let licence = LicenceApi::new(
        Arc::new(SocketSigner::new(&config.signer_socket)),
        Arc::clone(&clock),
    );
    let state = AppState {
        config: Arc::new(config),
        db,
        licence,
        clock,
        limits: Arc::new(Limits::default()),
    };
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!(%bind, "listening");
    // The peer address is the licence API's rate-limit client when no proxy names one.
    axum::serve(
        listener,
        router(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
}

/// Resolves on Ctrl+C, or on SIGTERM on unix (what systemd sends to stop a service).
async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::error!(%error, "cannot listen for Ctrl+C");
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                sigterm.recv().await;
            }
            Err(error) => {
                tracing::error!(%error, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
    tracing::info!("shutting down");
}
