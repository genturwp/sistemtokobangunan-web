//! stb-web: the SistemTokoBangunan website (RFC-0001, ADR-0003, ADR-0009).

pub mod admin_cli;
pub mod auth;
pub mod config;
pub mod db;
pub mod lead;
pub mod licence;
pub mod phone;
pub mod prospek;
pub mod release;
pub mod signer;
pub mod web;

#[cfg(test)]
mod test_support;
