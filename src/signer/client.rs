//! The website's side of the signer's socket (ADR-0105 §4).

use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use stb_licence::base32;

use super::{
    Answer, BUSY, IO_TIMEOUT, LOG_FAILED, MAX_LINE, Refusal, Request, Signer, SignerError,
};

/// The longest answer line read: a signature is 103 base32 characters.
const MAX_ANSWER: u64 = 1024;

/// Asks `stb-signer` on its Unix socket: connect, write one request line, read one answer line,
/// each side within [`IO_TIMEOUT`]. A blocking call: async code runs it on a blocking thread.
/// A payload whose request line would pass [`MAX_LINE`] is refused here, without connecting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketSigner {
    /// The signer's socket.
    pub path: PathBuf,
}

impl SocketSigner {
    /// A client of the signer listening at `path`.
    pub fn new(path: impl AsRef<Path>) -> SocketSigner {
        SocketSigner {
            path: path.as_ref().to_owned(),
        }
    }
}

impl Signer for SocketSigner {
    fn sign(&self, payload: &[u8]) -> Result<[u8; 64], SignerError> {
        let answer = self.ask(payload).map_err(SignerError::Unavailable)?;
        match (answer.signature, answer.error) {
            (Some(signature), None) => base32::decode(&signature)
                .ok()
                .and_then(|bytes| <[u8; 64]>::try_from(bytes.as_slice()).ok())
                .ok_or_else(|| SignerError::Unavailable(bad_answer())),
            (None, Some(error)) if error == BUSY => Err(SignerError::Busy),
            (None, Some(error)) if error == LOG_FAILED => Err(SignerError::Unavailable(
                io::Error::other("the signer cannot write its log"),
            )),
            (None, Some(error)) => Err(SignerError::Refused(error)),
            _ => Err(SignerError::Unavailable(bad_answer())),
        }
    }
}

impl SocketSigner {
    fn ask(&self, payload: &[u8]) -> io::Result<Answer> {
        let mut request = serde_json::to_vec(&Request {
            payload: base32::encode(payload),
        })?;
        request.push(b'\n');
        if request.len() > MAX_LINE {
            return Ok(Answer {
                signature: None,
                error: Some(Refusal::BadRequest.word().into()),
            });
        }
        let stream = UnixStream::connect(&self.path)?;
        stream.set_read_timeout(Some(IO_TIMEOUT))?;
        stream.set_write_timeout(Some(IO_TIMEOUT))?;
        (&stream).write_all(&request)?;
        let mut line = Vec::new();
        BufReader::new(&stream)
            .take(MAX_ANSWER)
            .read_until(b'\n', &mut line)?;
        let line = line.strip_suffix(b"\n").ok_or_else(bad_answer)?;
        serde_json::from_slice(line).map_err(|_| bad_answer())
    }
}

fn bad_answer() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "the signer's answer is not readable",
    )
}
