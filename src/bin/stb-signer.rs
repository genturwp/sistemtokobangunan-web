//! `stb-signer`: the only process that reads the licence private key (ADR-0004, ADR-0105 §4–§5).
//!
//! `stb-signer keygen <seed-file>` runs on the owner's laptop: it writes a new seed (mode 0600,
//! never over an existing file) and prints the public key in base32, the text the app builds in.
//! `stb-signer serve --key <file> --socket <path> --log <file> [--kid <n>]` runs on the server
//! under its own user: it reads the seed once, then signs on the socket until stopped.

use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use stb_licence::{base32, public_key};
use stb_web::signer::{self, ServeOptions, SigningService, SystemClock};

const USAGE: &str = "usage: stb-signer keygen <seed-file>
       stb-signer serve --key <file> --socket <path> --log <file> [--kid <n>]";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["keygen", file] => keygen(Path::new(file)),
        ["serve", options @ ..] => match ServeOptions::parse(options) {
            Ok(options) => serve(&options),
            Err(error) => {
                eprintln!("error: {error}\n{USAGE}");
                ExitCode::from(2)
            }
        },
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// Prints only the public key on stdout; the advice goes to stderr.
fn keygen(file: &Path) -> ExitCode {
    match signer::keygen(file) {
        Ok(public) => {
            println!("{}", base32::encode(&public));
            eprintln!(
                "seed written to {} (mode 0600). Keep it in the password manager, copy it to \
                 the server, then delete this copy.",
                file.display()
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Reads the seed, opens the log, binds the socket and serves; returns only on a start-up error.
fn serve(options: &ServeOptions) -> ExitCode {
    let seed = match signer::read_seed(&options.key) {
        Ok(seed) => seed,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    // Not a secret: printed so the operator can compare it with the key the app builds in.
    let public = base32::encode(&public_key(&seed));
    let service = match SigningService::new(seed, options.kid, &options.log, Arc::new(SystemClock))
    {
        Ok(service) => Arc::new(service),
        Err(error) => {
            eprintln!(
                "error: cannot open the log {}: {error}",
                options.log.display()
            );
            return ExitCode::FAILURE;
        }
    };
    let listener = match signer::bind(&options.socket) {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!(
                "error: cannot listen on {}: {error}",
                options.socket.display()
            );
            return ExitCode::FAILURE;
        }
    };
    eprintln!(
        "stb-signer: kid {} public key {public}; listening on {}",
        options.kid,
        options.socket.display()
    );
    signer::serve(listener, service);
    ExitCode::FAILURE
}
