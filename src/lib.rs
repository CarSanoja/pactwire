#![forbid(unsafe_code)]
#![warn(clippy::all)]

//! Pactwire v0.2.0 — Signal + Magic Wormhole for personal AI agents.
//!
//! Single-binary Rust protocol providing:
//! - Audited `zeroize` E2E cryptography (`X25519`, `Ed25519`, `Scrypt`, `HKDF-SHA256`,
//!   `ChaCha20-Poly1305`) with per-frame symmetric HKDF ratcheting and traffic-padding buckets.
//! - Async `tokio`/`axum` zero-knowledge blind mailbox relay.
//! - Multi-turn cumulative outbound `DisclosureFirewall` and peer-taint echo guard.
//! - Out-of-band bilateral `Ed25519` human signoff with offline-verifiable receipts and
//!   SHA-256 hash-chained SQLite audit ledger.
//! - Plug-and-play stdio MCP server for OpenClaw, Claude Code, Hermes, Codex, and Cursor.

pub mod crypto;
pub mod firewall;
pub mod hardware;
pub mod ledger;
pub mod llm;
pub mod mcp;
pub mod packs;
pub mod pact;
pub mod redteam;
pub mod relay;
pub mod session;
pub mod ui;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
