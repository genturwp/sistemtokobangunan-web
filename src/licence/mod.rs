//! Licence keys and their activations on the website (ADR-0105 §1–§3, RFC-0006 *The website*).
//!
//! [`rules`] decides what an activation request does; [`repo`] reads and writes the
//! `licence_key` and `activation` tables; [`issue`] builds, signs and checks the licences and
//! notices it hands out. The formats (keys, fingerprint parts, signed licences)
//! come from the app's `stb-licence` crate (ADR-0101 §1).

pub mod issue;
pub mod repo;
pub mod rules;

use stb_licence::{LicenceEdition, LicenceKey};
use time::{Date, OffsetDateTime};

/// How an activation came about (the `activation.how` column).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How {
    /// The app activated online through the API.
    Online,
    /// Support signed a request code within the limit.
    RequestCode,
    /// Support signed a request code beyond the limit (ADR-0105 §3).
    Support,
}

impl How {
    /// The text stored in `activation.how`.
    pub fn code(self) -> &'static str {
        match self {
            How::Online => "online",
            How::RequestCode => "request_code",
            How::Support => "support",
        }
    }

    /// The value of a stored code; `None` for any other text.
    pub fn from_code(code: &str) -> Option<How> {
        match code {
            "online" => Some(How::Online),
            "request_code" => Some(How::RequestCode),
            "support" => Some(How::Support),
            _ => None,
        }
    }
}

/// A new licence key as the owner makes it (ADR-0105 §6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewKey {
    pub key: LicenceKey,
    pub buyer_name: Option<String>,
    pub whatsapp: Option<String>,
    pub store_name: String,
    pub edition: LicenceEdition,
    pub update_until: Date,
    pub note: Option<String>,
}

/// A row of `licence_key`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRow {
    pub id: i64,
    pub key: LicenceKey,
    pub buyer_name: Option<String>,
    pub whatsapp: Option<String>,
    pub store_name: String,
    pub edition: LicenceEdition,
    pub update_until: Date,
    pub created_at: OffsetDateTime,
    /// The last change of edition or update-until, if any.
    pub changed_at: Option<OffsetDateTime>,
    /// When the key was blocked (refund), if it was.
    pub blocked_at: Option<OffsetDateTime>,
    pub note: Option<String>,
}

/// A row of `activation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivationRow {
    /// The activation number a licence and a notice carry.
    pub act: i64,
    pub key_id: i64,
    /// Part A and part B as last signed; `""` for a part the PC could not read.
    pub fp: [String; 2],
    pub activated_at: OffsetDateTime,
    pub revoked_at: Option<OffsetDateTime>,
    pub signed_at: Option<OffsetDateTime>,
    pub how: How,
    /// Whether this activation was a move counted against the limit.
    pub counted: bool,
}
