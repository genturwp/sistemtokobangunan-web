//! The activation rules (ADR-0105 §2–§3): same PC, the first activation, three moves a year.

use stb_licence::{Fingerprint, FpMatch};
use time::Duration;

use super::ActivationRow;

/// Counted moves allowed in [`MOVE_WINDOW`] (FR-M19-03; owner's PRD reading, ADR-0105 §3).
pub const MOVES_PER_YEAR: u32 = 3;

/// The window in which counted moves are counted: the last 365 days.
pub const MOVE_WINDOW: Duration = Duration::days(365);

/// What an activation request does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// The PC matches the active activation on either part: sign again for `act`, count nothing.
    SamePc { act: i64 },
    /// The key's first activation: record it, not counted.
    First,
    /// Another PC: revoke the active activation (if any) and record a counted one.
    Move { revoke: Option<i64> },
    /// Another PC, with [`MOVES_PER_YEAR`] counted moves already in the window.
    LimitReached,
    /// The PC could read neither part (ADR-0102 §3).
    UnreadablePc,
}

/// Decides an activation request for `fp`, the PC's parts (`""` for one it could not read).
///
/// `active` is the key's active activation, `had_any` whether the key was ever activated,
/// `counted_moves_365` the counted moves since [`MOVE_WINDOW`] ago, and `force` support's
/// permission to go beyond the limit (ADR-0105 §3, `licence-sign-request --force`). A blocked or
/// unknown key is the caller's to refuse before asking.
///
/// In order: a PC with neither part is [`Decision::UnreadablePc`]; a PC matching the active
/// activation on either part is [`Decision::SamePc`]; a key never activated gets
/// [`Decision::First`]; anything else is a move, refused with [`Decision::LimitReached`] once
/// [`MOVES_PER_YEAR`] counted moves fall in the window, unless `force`.
pub fn decide(
    active: Option<&ActivationRow>,
    had_any: bool,
    counted_moves_365: u32,
    fp: &[String; 2],
    force: bool,
) -> Decision {
    let pc = Fingerprint {
        a: Some(fp[0].clone()).filter(|part| !part.is_empty()),
        b: Some(fp[1].clone()).filter(|part| !part.is_empty()),
    };
    if pc.a.is_none() && pc.b.is_none() {
        return Decision::UnreadablePc;
    }
    if let Some(active) = active {
        // The app's own rule (ADR-0102 §2): either part matching is the same PC; an empty part
        // matches nothing.
        if pc.matches(&active.fp) != FpMatch::None {
            return Decision::SamePc { act: active.act };
        }
    }
    if active.is_none() && !had_any {
        return Decision::First;
    }
    if counted_moves_365 >= MOVES_PER_YEAR && !force {
        return Decision::LimitReached;
    }
    Decision::Move {
        revoke: active.map(|active| active.act),
    }
}
