//! Signed licences and notices as the website hands them out (ADR-0101 §3–§4, ADR-0105 §4;
//! plan 27 rulings Z18, Z21).
//!
//! The payload is written with `serde_json`, those exact bytes go to the signer, the signature
//! that comes back is checked by [`open`]ing the sealed text with the public key of `kid` 1, and
//! only then is the text answered. The API (Task 6) and the server commands (Task 7) both come
//! through here.

use stb_licence::{
    LicenceError, LicencePayload, NoticeKind, NoticePayload, Opened, PartKind, PublicKeyEntry,
    fingerprint_part, open, seal, validate_payload,
};
use time::OffsetDateTime;

use super::{ActivationRow, KeyRow};
use crate::signer::{DEFAULT_KID, Signer, SignerError};

/// The payload format the website writes.
const FORMAT: u32 = 1;

/// Why no signed text could be made.
#[derive(Debug, thiserror::Error)]
pub enum IssueError {
    /// The signer refused, is at its cap, or cannot be reached.
    #[error(transparent)]
    Signer(#[from] SignerError),
    /// The payload could not be written (an `act` that is not positive, a timestamp `time`
    /// cannot write).
    #[error("the payload cannot be written: {0}")]
    Payload(String),
    /// The returned signature does not open with the public key of `kid` 1, or the opened
    /// payload is not the one sent (ruling Z21).
    #[error("the signed text does not open with the public key: {0}")]
    Verify(String),
}

/// The licence for activation `activation` of `key`, signed at `issued` (ADR-0101 §3): the key's
/// store, edition (its flags and limits) and update-until, the activation's `act`, and its parts
/// as stored (ruling Z18: after [`super::repo::mark_signed`], so a known part is kept when the PC
/// sent `""`). `issued` is truncated to the second, in UTC, like the stored `signed_at`.
pub fn licence_payload(
    key: &KeyRow,
    activation: &ActivationRow,
    issued: OffsetDateTime,
) -> Result<LicencePayload, IssueError> {
    let edition = key.edition;
    Ok(LicencePayload {
        v: FORMAT,
        kid: DEFAULT_KID,
        key: key.key.as_str().to_owned(),
        store: key.store_name.clone(),
        edition,
        flags: edition
            .standard_flags()
            .iter()
            .map(|flag| (*flag).to_owned())
            .collect(),
        max_users: edition.max_users(),
        devices: edition.devices(),
        issued: utc_second(issued),
        update_until: key.update_until,
        act: act_number(activation.act)?,
        fp: activation.fp.clone(),
    })
}

/// The notice of `kind` for activation `act` of `key`, dated `at` (ADR-0101 §4, ADR-0104 §4):
/// for a moved notice the activation's `revoked_at`, for a blocked one the key's `blocked_at`.
pub fn notice_payload(
    kind: NoticeKind,
    key: &KeyRow,
    act: i64,
    at: OffsetDateTime,
) -> Result<NoticePayload, IssueError> {
    Ok(NoticePayload {
        v: FORMAT,
        kid: DEFAULT_KID,
        kind,
        key: key.key.as_str().to_owned(),
        act: act_number(act)?,
        at: utc_second(at),
    })
}

/// Whether a licence can be signed for `key` (its store name, edition and update-until): the
/// licence [`licence_payload`] writes for it on a placeholder activation passes the crate's
/// [`validate_payload`], the check the signer and the app make (ADR-0105 §4). So a key the
/// owner makes is checked by the format's own rules, never a second copy of them (`store`: not
/// blank, at most 100 characters, no control characters).
pub fn is_signable(key: &KeyRow) -> bool {
    let placeholder = ActivationRow {
        act: 1,
        key_id: key.id,
        fp: [
            fingerprint_part(PartKind::MachineGuid, "placeholder"),
            String::new(),
        ],
        activated_at: key.created_at,
        revoked_at: None,
        signed_at: None,
        how: super::How::Online,
        counted: false,
    };
    licence_payload(key, &placeholder, key.created_at)
        .ok()
        .and_then(|payload| serde_json::to_vec(&payload).ok())
        .is_some_and(|bytes| validate_payload(&bytes).is_ok())
}

/// Builds, signs, verifies and seals the licence for `activation` of `key` (see
/// [`licence_payload`]). A blocking call: the signer is asked over its socket.
pub fn signed_licence(
    signer: &dyn Signer,
    public_key: &[u8; 32],
    key: &KeyRow,
    activation: &ActivationRow,
    issued: OffsetDateTime,
) -> Result<String, IssueError> {
    let payload = licence_payload(key, activation, issued)?;
    let bytes = serde_json::to_vec(&payload).map_err(|e| IssueError::Payload(e.to_string()))?;
    sign_and_check(signer, public_key, &bytes, &Opened::Licence(payload))
}

/// Builds, signs, verifies and seals a notice (see [`notice_payload`]). A blocking call.
pub fn signed_notice(
    signer: &dyn Signer,
    public_key: &[u8; 32],
    kind: NoticeKind,
    key: &KeyRow,
    act: i64,
    at: OffsetDateTime,
) -> Result<String, IssueError> {
    let payload = notice_payload(kind, key, act, at)?;
    let bytes = serde_json::to_vec(&payload).map_err(|e| IssueError::Payload(e.to_string()))?;
    sign_and_check(signer, public_key, &bytes, &Opened::Notice(payload))
}

/// Signs `bytes`, seals them, and answers the text only when it opens with `public_key` as
/// `kid` 1 and gives back exactly `expected` (ruling Z21).
fn sign_and_check(
    signer: &dyn Signer,
    public_key: &[u8; 32],
    bytes: &[u8],
    expected: &Opened,
) -> Result<String, IssueError> {
    let signature = signer.sign(bytes)?;
    let text = seal(bytes, &signature);
    let keys = [PublicKeyEntry {
        kid: DEFAULT_KID,
        key: *public_key,
    }];
    let opened = open(&text, &keys)
        .map_err(|error: LicenceError| IssueError::Verify(format!("{error:?}")))?;
    if &opened == expected {
        Ok(text)
    } else {
        Err(IssueError::Verify("the opened payload differs".into()))
    }
}

/// `act` as a payload carries it: positive.
fn act_number(act: i64) -> Result<u64, IssueError> {
    u64::try_from(act)
        .ok()
        .filter(|act| *act > 0)
        .ok_or_else(|| IssueError::Payload("act is not positive".into()))
}

/// `at` in UTC, to the second, as stored and as a payload writes it.
pub fn utc_second(at: OffsetDateTime) -> OffsetDateTime {
    at.to_offset(time::UtcOffset::UTC).truncate_to_second()
}
